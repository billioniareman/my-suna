import hmac
import base64
import json
from fastapi import HTTPException, Request, Header
from typing import Optional, Dict, Any
import jwt
from jwt.exceptions import PyJWTError
from jwt import PyJWKClient
import httpx
from core.utils.logger import structlog
from core.utils.config import config
from core.services.supabase import DBConnection
from core.services import redis
from core.utils.logger import logger, structlog


def _constant_time_compare(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing attacks."""
    return hmac.compare_digest(a.encode('utf-8'), b.encode('utf-8'))


# JWKS client cache for ES256 token verification
_jwks_client: Optional[PyJWKClient] = None
_jwks_cache: Optional[Dict[str, Any]] = None
_jwks_cache_time: Optional[float] = None
JWKS_CACHE_TTL = 3600  # Cache JWKS for 1 hour


async def _fetch_jwks_with_auth() -> Dict[str, Any]:
    """
    Fetch JWKS from Supabase with proper authentication.
    Supabase requires the apikey header to access the JWKS endpoint.
    """
    global _jwks_cache, _jwks_cache_time
    import time
    
    # Return cached JWKS if still valid
    if _jwks_cache and _jwks_cache_time:
        if time.time() - _jwks_cache_time < JWKS_CACHE_TTL:
            logger.debug("Using cached JWKS")
            return _jwks_cache
    
    supabase_url = config.SUPABASE_URL
    supabase_anon_key = config.SUPABASE_ANON_KEY
    
    if not supabase_url:
        raise ValueError("SUPABASE_URL is not configured")
    if not supabase_anon_key:
        raise ValueError("SUPABASE_ANON_KEY is not configured - required for JWKS access")
    
    # Remove trailing slash if present
    supabase_url = supabase_url.rstrip('/')
    # Supabase JWKS endpoint requires apikey header
    jwks_url = f"{supabase_url}/auth/v1/.well-known/jwks.json"
    
    try:
        logger.debug(f"Fetching JWKS from {jwks_url}")
        async with httpx.AsyncClient() as client:
            response = await client.get(
                jwks_url,
                headers={"apikey": supabase_anon_key},
                timeout=10.0
            )
            response.raise_for_status()
            jwks_data = response.json()
            
            # Cache the JWKS
            _jwks_cache = jwks_data
            _jwks_cache_time = time.time()
            
            logger.debug(f"JWKS fetched successfully, {len(jwks_data.get('keys', []))} keys found")
            return jwks_data
    except httpx.HTTPStatusError as e:
        logger.error(f"HTTP error fetching JWKS: {e.response.status_code} - {e.response.text}")
        raise
    except Exception as e:
        logger.error(f"Failed to fetch JWKS: {type(e).__name__}: {str(e)}")
        raise


def _get_jwks_client() -> PyJWKClient:
    """
    Get or create PyJWKClient for fetching JWKS from Supabase.
    Note: This is a synchronous wrapper, but JWKS fetching is async.
    For async contexts, use _fetch_jwks_with_auth() directly.
    """
    global _jwks_client
    
    if _jwks_client is None:
        supabase_url = config.SUPABASE_URL
        if not supabase_url:
            logger.error("SUPABASE_URL is not configured - cannot initialize JWKS client")
            raise ValueError("SUPABASE_URL is not configured")
        
        # Remove trailing slash if present
        supabase_url = supabase_url.rstrip('/')
        # Try the standard endpoint first (may require apikey header)
        jwks_url = f"{supabase_url}/auth/v1/.well-known/jwks.json"
        
        try:
            logger.debug(f"Initializing JWKS client for {jwks_url}")
            # Note: PyJWKClient may not support custom headers, so we'll handle auth in async fetch
            _jwks_client = PyJWKClient(jwks_url, cache_keys=True)
            logger.debug("JWKS client initialized successfully")
        except Exception as e:
            logger.error(f"Failed to initialize JWKS client: {type(e).__name__}: {str(e)}")
            raise
    
    return _jwks_client


async def verify_admin_api_key(x_admin_api_key: Optional[str] = Header(None)):
    if not config.KORTIX_ADMIN_API_KEY:
        raise HTTPException(
            status_code=500,
            detail="Admin API key not configured on server"
        )
    
    if not x_admin_api_key:
        raise HTTPException(
            status_code=401,
            detail="Admin API key required. Include X-Admin-Api-Key header."
        )
    
    # Use constant-time comparison to prevent timing attacks
    if not _constant_time_compare(x_admin_api_key, config.KORTIX_ADMIN_API_KEY):
        raise HTTPException(
            status_code=403,
            detail="Invalid admin API key"
        )
    
    return True


async def _decode_jwt_with_verification(token: str) -> dict:
    """
    Decode and verify JWT token using Supabase JWT secret.
    
    This function properly validates the JWT signature to prevent token forgery.
    """
    jwt_secret = config.SUPABASE_JWT_SECRET
    
    if not jwt_secret:
        logger.error("SUPABASE_JWT_SECRET is not configured - JWT verification disabled!")
        raise HTTPException(
            status_code=500,
            detail="Server authentication configuration error"
        )
    
    # Clean the JWT secret (remove any leading/trailing whitespace that might cause issues)
    if isinstance(jwt_secret, str):
        jwt_secret = jwt_secret.strip()
        if not jwt_secret:
            logger.error("SUPABASE_JWT_SECRET is empty after stripping whitespace!")
            raise HTTPException(
                status_code=500,
                detail="Server authentication configuration error - JWT secret is empty"
            )
    
    # Validate token format before attempting decode
    if not token or not isinstance(token, str):
        logger.warning("JWT token is empty or invalid type")
        raise HTTPException(
            status_code=401,
            detail="Invalid token format",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    # Check if token has the basic JWT structure (three parts separated by dots)
    token_parts = token.split('.')
    if len(token_parts) != 3:
        logger.warning(f"JWT token has invalid structure (expected 3 parts, got {len(token_parts)})")
        raise HTTPException(
            status_code=401,
            detail="Invalid token format",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    # Log token info for debugging (first 20 chars only for security)
    logger.debug(f"Attempting JWT decode - token prefix: {token[:20]}..., secret length: {len(jwt_secret)}")
    
    # Decode token header to detect algorithm (without verification)
    token_header = None
    token_kid = None
    token_algorithm = 'unknown'
    try:
        header_part = token_parts[0]
        # Add padding if needed for base64 decode
        header_part += '=' * (4 - len(header_part) % 4)
        # Use base64 module explicitly to avoid any scoping issues
        decoded_header = base64.urlsafe_b64decode(header_part)
        token_header = json.loads(decoded_header.decode('utf-8'))
        token_algorithm = token_header.get('alg', 'unknown')
        token_kid = token_header.get('kid')  # Key ID for JWKS lookup
        logger.debug(f"Token algorithm detected: {token_algorithm}, kid: {token_kid}")
    except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as e:
        logger.debug(f"Could not decode token header: {type(e).__name__}: {str(e)}")
        token_algorithm = 'unknown'
    except Exception as e:
        logger.debug(f"Unexpected error decoding token header: {type(e).__name__}: {str(e)}")
        token_algorithm = 'unknown'
    
    try:
        # If algorithm is explicitly ES256, we MUST use ES256 (no fallback)
        if token_algorithm == 'ES256':
            logger.debug("Token uses ES256, attempting JWKS verification")
            try:
                # Fetch JWKS with authentication (includes apikey header)
                jwks_data = await _fetch_jwks_with_auth()
                
                # Find the key matching the token's kid (key ID)
                if not token_kid:
                    raise ValueError("Token missing 'kid' (key ID) in header - cannot find matching JWK")
                
                matching_key = None
                for key in jwks_data.get('keys', []):
                    if key.get('kid') == token_kid:
                        matching_key = key
                        break
                
                if not matching_key:
                    raise ValueError(f"No matching JWK found for kid: {token_kid}")
                
                # Convert JWK to public key for verification
                from jwt.algorithms import ECAlgorithm
                public_key = ECAlgorithm.from_jwk(json.dumps(matching_key))
                
                # Verify token with ES256 and public key from JWKS
                decoded = jwt.decode(
                    token,
                    public_key,
                    algorithms=["ES256"],
                    options={
                        "verify_signature": True,
                        "verify_exp": True,
                        "verify_aud": False,  # Supabase doesn't always set audience
                        "verify_iss": False,  # Issuer varies by project
                    }
                )
                logger.debug(f"ES256 JWT decode successful - user_id: {decoded.get('sub', 'N/A')[:8] if decoded.get('sub') else 'N/A'}...")
                return decoded
            except Exception as e:
                logger.warning(f"ES256 JWKS verification failed: {type(e).__name__}: {str(e)}")
                # Don't fall back to HS256 for ES256 tokens - re-raise the error
                raise
        
        # For unknown algorithm, try ES256 first, then HS256
        if token_algorithm == 'unknown':
            logger.debug("Token algorithm unknown, trying ES256 first")
            try:
                # Fetch JWKS with authentication (includes apikey header)
                jwks_data = await _fetch_jwks_with_auth()
                
                # Try to find the key matching the token's kid (if available)
                # If no kid, try the first key
                matching_key = None
                if token_kid:
                    for key in jwks_data.get('keys', []):
                        if key.get('kid') == token_kid:
                            matching_key = key
                            break
                else:
                    # No kid in token, try first key
                    keys = jwks_data.get('keys', [])
                    if keys:
                        matching_key = keys[0]
                        logger.debug(f"No kid in token, using first JWK: {matching_key.get('kid', 'no-kid')}")
                
                if not matching_key:
                    raise ValueError("No JWK found in JWKS")
                
                # Convert JWK to public key for verification
                from jwt.algorithms import ECAlgorithm
                public_key = ECAlgorithm.from_jwk(json.dumps(matching_key))
                
                # Verify token with ES256 and public key from JWKS
                decoded = jwt.decode(
                    token,
                    public_key,
                    algorithms=["ES256"],
                    options={
                        "verify_signature": True,
                        "verify_exp": True,
                        "verify_aud": False,  # Supabase doesn't always set audience
                        "verify_iss": False,  # Issuer varies by project
                    }
                )
                logger.debug(f"ES256 JWT decode successful (algorithm was unknown) - user_id: {decoded.get('sub', 'N/A')[:8] if decoded.get('sub') else 'N/A'}...")
                return decoded
            except jwt.InvalidAlgorithmError:
                # Token is not ES256, try HS256
                logger.debug("ES256 failed (token is not ES256), trying HS256")
            except Exception as e:
                # Other ES256 errors - log but try HS256 as fallback
                logger.debug(f"ES256 verification failed, trying HS256: {type(e).__name__}: {str(e)}")
        
        # Try HS256 with Legacy JWT Secret (Supabase's legacy token format)
        logger.debug("Attempting HS256 verification with Legacy JWT Secret")
        decoded = jwt.decode(
            token,
            jwt_secret,
            algorithms=["HS256"],
            options={
                "verify_signature": True,
                "verify_exp": True,
                "verify_aud": False,  # Supabase doesn't always set audience
                "verify_iss": False,  # Issuer varies by project
            }
        )
        logger.debug(f"HS256 JWT decode successful - user_id: {decoded.get('sub', 'N/A')[:8] if decoded.get('sub') else 'N/A'}...")
        return decoded
    except jwt.ExpiredSignatureError:
        logger.debug("JWT token has expired")
        raise HTTPException(
            status_code=401,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.InvalidSignatureError as e:
        logger.warning(f"JWT signature verification failed - possible token forgery attempt: {str(e)}")
        # Log additional debug info (without exposing secrets)
        logger.debug(f"Token length: {len(token)}, Secret length: {len(jwt_secret)}, Secret configured: {bool(jwt_secret)}")
        raise HTTPException(
            status_code=401,
            detail="Invalid token signature - token may be from a different project or secret mismatch",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.DecodeError as e:
        logger.warning(f"JWT decode error (malformed token): {str(e)}")
        # Try to decode without verification to see what the issue is
        try:
            # Decode header and payload without verification for debugging
            header_part = token_parts[0]
            payload_part = token_parts[1]
            # Add padding if needed for base64 decode
            header_part += '=' * (4 - len(header_part) % 4)
            payload_part += '=' * (4 - len(payload_part) % 4)
            header = base64.urlsafe_b64decode(header_part)
            payload = base64.urlsafe_b64decode(payload_part)
            logger.debug(f"Token header: {header.decode('utf-8')}, payload preview: {payload.decode('utf-8')[:100]}")
        except Exception as decode_err:
            logger.debug(f"Could not decode token parts for debugging: {str(decode_err)}")
        raise HTTPException(
            status_code=401,
            detail=f"Invalid token format: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.InvalidKeyError as e:
        logger.error(f"JWT secret key error: {str(e)}")
        logger.error(f"Secret length: {len(jwt_secret) if jwt_secret else 0}, Secret type: {type(jwt_secret)}")
        raise HTTPException(
            status_code=500,
            detail="Server authentication configuration error - invalid JWT secret",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except jwt.InvalidAlgorithmError as e:
        # This happens when token algorithm doesn't match allowed algorithms
        error_msg = str(e)
        logger.warning(f"JWT algorithm mismatch: {error_msg} (token algorithm: {token_algorithm})")
        
        # Try to provide helpful error message
        if token_algorithm == 'ES256':
            raise HTTPException(
                status_code=401,
                detail="Token uses ES256 algorithm but server expects HS256. Please use a Supabase JWT token signed with HS256.",
                headers={"WWW-Authenticate": "Bearer"}
            )
        else:
            raise HTTPException(
                status_code=401,
                detail=f"Token algorithm '{token_algorithm}' is not supported. Server only accepts HS256 tokens.",
                headers={"WWW-Authenticate": "Bearer"}
            )
    except PyJWTError as e:
        error_type = type(e).__name__
        error_msg = str(e)
        logger.warning(f"JWT decode error ({error_type}): {error_msg}")
        logger.debug(f"Token length: {len(token)}, Secret length: {len(jwt_secret) if jwt_secret else 0}")
        raise HTTPException(
            status_code=401,
            detail=f"Invalid token ({error_type}): {error_msg}",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except Exception as e:
        # Catch any other unexpected errors
        error_type = type(e).__name__
        error_msg = str(e)
        logger.error(f"Unexpected error during JWT decode ({error_type}): {error_msg}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Authentication error: {error_msg}",
            headers={"WWW-Authenticate": "Bearer"}
        )

async def get_account_id_from_thread(thread_id: str, db: "DBConnection") -> str:
    """
    Get account_id from thread_id.
    
    Raises:
        ValueError: If thread not found or has no account_id
    """
    try:
        client = await db.client
        thread_result = await client.table('threads').select('account_id').eq('thread_id', thread_id).limit(1).execute()
        
        if not thread_result.data:
            raise ValueError(f"Could not find thread with ID: {thread_id}")
        
        account_id = thread_result.data[0]['account_id']
        if not account_id:
            raise ValueError("Thread has no associated account_id")
        
        return account_id
    except Exception as e:
        structlog.get_logger().error(f"Error getting account_id from thread: {e}")
        raise


async def _get_user_id_from_account_cached(account_id: str) -> Optional[str]:
    cache_key = f"account_user:{account_id}"
    
    try:
        cached_user_id = await redis.get(cache_key)
        if cached_user_id:
            return cached_user_id.decode('utf-8') if isinstance(cached_user_id, bytes) else cached_user_id
    except Exception as e:
        structlog.get_logger().warning(f"Redis cache lookup failed for account {account_id}: {e}")
    
    try:
        db = DBConnection()
        await db.initialize()
        client = await db.client
        
        user_result = await client.schema('basejump').table('accounts').select(
            'primary_owner_user_id'
        ).eq('id', account_id).limit(1).execute()
        
        if user_result.data:
            user_id = user_result.data[0]['primary_owner_user_id']
            
            try:
                await redis.setex(cache_key, 300, user_id)
            except Exception as e:
                structlog.get_logger().warning(f"Failed to cache user lookup: {e}")
                
            return user_id
        
        return None
        
    except Exception as e:
        structlog.get_logger().error(f"Database lookup failed for account {account_id}: {e}")
        return None

async def verify_and_get_user_id_from_jwt(request: Request) -> str:
    x_api_key = request.headers.get('x-api-key')

    if x_api_key:
        try:
            if ':' not in x_api_key:
                raise HTTPException(
                    status_code=401,
                    detail="Invalid API key format. Expected format: pk_xxx:sk_xxx",
                    headers={"WWW-Authenticate": "Bearer"}
                )
            
            public_key, secret_key = x_api_key.split(':', 1)
            
            from core.services.api_keys import APIKeyService
            db = DBConnection()
            await db.initialize()
            api_key_service = APIKeyService(db)
            
            validation_result = await api_key_service.validate_api_key(public_key, secret_key)
            
            if validation_result.is_valid:
                user_id = await _get_user_id_from_account_cached(str(validation_result.account_id))
                
                if user_id:
                    structlog.contextvars.bind_contextvars(
                        user_id=user_id,
                        auth_method="api_key",
                        api_key_id=str(validation_result.key_id),
                        public_key=public_key
                    )
                    return user_id
                else:
                    # Log detailed error for debugging but return generic message
                    logger.warning(f"API key valid but account not found: {public_key[:8]}...")
                    raise HTTPException(
                        status_code=401,
                        detail="Invalid API key",
                        headers={"WWW-Authenticate": "Bearer"}
                    )
            else:
                # Log detailed error for debugging but return generic message to prevent enumeration
                logger.debug(f"API key validation failed: {validation_result.error_message}")
                raise HTTPException(
                    status_code=401,
                    detail="Invalid API key",
                    headers={"WWW-Authenticate": "Bearer"}
                )
        except HTTPException:
            raise
        except Exception as e:
            structlog.get_logger().error(f"Error validating API key: {e}")
            raise HTTPException(
                status_code=401,
                detail="API key validation failed",
                headers={"WWW-Authenticate": "Bearer"}
            )

    auth_header = request.headers.get('Authorization')
    
    if not auth_header or not auth_header.startswith('Bearer '):
        raise HTTPException(
            status_code=401,
            detail="No valid authentication credentials found",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    # Extract token from "Bearer <token>" format
    # Handle cases where there might be multiple spaces
    token_parts = auth_header.split(' ', 1)
    if len(token_parts) != 2 or not token_parts[1]:
        logger.warning("Authorization header has invalid format")
        raise HTTPException(
            status_code=401,
            detail="Invalid authorization header format",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    token = token_parts[1].strip()
    
    if not token:
        logger.warning("JWT token is empty after extraction")
        raise HTTPException(
            status_code=401,
            detail="No token provided",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    try:
        payload = await _decode_jwt_with_verification(token)
        user_id = payload.get('sub')
        
        if not user_id:
            raise HTTPException(
                status_code=401,
                detail="Invalid token",
                headers={"WWW-Authenticate": "Bearer"}
            )

        structlog.contextvars.bind_contextvars(
            user_id=user_id,
            auth_method="jwt"
        )
        return user_id
        
    except HTTPException:
        # Re-raise HTTPExceptions from _decode_jwt_with_verification
        raise
    except Exception as e:
        logger.warning(f"Unexpected JWT error: {str(e)}")
        raise HTTPException(
            status_code=401,
            detail="Invalid token",
            headers={"WWW-Authenticate": "Bearer"}
        )


async def get_optional_user_id_from_jwt(request: Request) -> Optional[str]:
    try:
        return await verify_and_get_user_id_from_jwt(request)
    except HTTPException:
        return None

    
async def get_user_id_from_stream_auth(
    request: Request,
    token: Optional[str] = None
) -> str:
    """
    Authenticate user for streaming endpoints.
    Supports JWT via Authorization header or token query param.
    """
    logger.debug(f"🔐 get_user_id_from_stream_auth called - has_token: {bool(token)}")
    
    try:
        # Try JWT header first
        try:
            user_id = await verify_and_get_user_id_from_jwt(request)
            logger.debug(f"✅ Authenticated via JWT header: {user_id[:8]}...")
            return user_id
        except HTTPException:
            pass
        
        # Try token query param (for SSE/EventSource which can't set headers)
        if token:
            try:
                payload = await _decode_jwt_with_verification(token)
                user_id = payload.get('sub')
                if user_id:
                    structlog.contextvars.bind_contextvars(
                        user_id=user_id,
                        auth_method="jwt_query"
                    )
                    logger.debug(f"✅ Authenticated via token param: {user_id[:8]}...")
                    return user_id
            except HTTPException:
                logger.debug("❌ Token param auth failed: invalid token")
            except Exception as e:
                logger.debug(f"❌ Token param auth failed: {str(e)}")
        
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"}
        )
    except HTTPException:
        raise
    except Exception as e:
        error_msg = str(e)
        if "cannot schedule new futures after shutdown" in error_msg or "connection is closed" in error_msg:
            raise HTTPException(status_code=503, detail="Server is shutting down")
        raise HTTPException(status_code=500, detail=f"Authentication error: {str(e)}")

async def get_optional_user_id(request: Request) -> Optional[str]:
    auth_header = request.headers.get('Authorization')
    
    if not auth_header or not auth_header.startswith('Bearer '):
        return None
    
    # Extract token from "Bearer <token>" format
    # Handle cases where there might be multiple spaces
    token_parts = auth_header.split(' ', 1)
    if len(token_parts) != 2 or not token_parts[1]:
        return None
    
    token = token_parts[1].strip()
    
    if not token:
        return None
    
    try:
        payload = await _decode_jwt_with_verification(token)
        
        user_id = payload.get('sub')
        if user_id:
            structlog.contextvars.bind_contextvars(
                user_id=user_id
            )
        
        return user_id
    except HTTPException:
        return None
    except Exception:
        return None

get_optional_current_user_id_from_jwt = get_optional_user_id

async def verify_and_get_agent_authorization(client, agent_id: str, user_id: str) -> dict:
    try:
        agent_result = await client.table('agents').select('*').eq('agent_id', agent_id).eq('account_id', user_id).execute()
        
        if not agent_result.data:
            raise HTTPException(status_code=404, detail="Worker not found or access denied")
        
        return agent_result.data[0]
        
    except HTTPException:
        raise
    except Exception as e:
        structlog.error(f"Error verifying agent access for agent {agent_id}, user {user_id}: {str(e)}")
        raise HTTPException(status_code=500, detail="Failed to verify agent access")

async def verify_and_authorize_thread_access(client, thread_id: str, user_id: Optional[str]):
    """
    Verify that a user has access to a thread.
    Supports both authenticated and anonymous access (for public threads).
    
    Args:
        client: Supabase client
        thread_id: Thread ID to check
        user_id: User ID (can be None for anonymous users accessing public threads)
    """
    try:
        # Get thread data first
        thread_result = await client.table('threads').select('*').eq('thread_id', thread_id).execute()

        if not thread_result.data or len(thread_result.data) == 0:
            raise HTTPException(status_code=404, detail="Thread not found")
        
        thread_data = thread_result.data[0]
        
        # Check if thread's project is public - allow anonymous access
        project_id = thread_data.get('project_id')
        if project_id:
            project_result = await client.table('projects').select('is_public').eq('project_id', project_id).execute()
            if project_result.data and len(project_result.data) > 0:
                if project_result.data[0].get('is_public'):
                    structlog.get_logger().debug(f"Public thread access granted: {thread_id}")
                    return True
        
        # If not public, user must be authenticated
        if not user_id:
            raise HTTPException(status_code=403, detail="Authentication required for private threads")
        
        # Check if user is an admin (admins have access to all threads)
        admin_result = await client.table('user_roles').select('role').eq('user_id', user_id).execute()
        if admin_result.data and len(admin_result.data) > 0:
            role = admin_result.data[0].get('role')
            if role in ('admin', 'super_admin'):
                structlog.get_logger().debug(f"Admin access granted for thread {thread_id}", user_role=role)
                return True
        
        # Check if user owns the thread
        if thread_data['account_id'] == user_id:
            return True
        
        # Check if user is a team member of the account
        account_id = thread_data.get('account_id')
        if account_id:
            account_user_result = await client.schema('basejump').from_('account_user').select('account_role').eq('user_id', user_id).eq('account_id', account_id).execute()
            if account_user_result.data and len(account_user_result.data) > 0:
                return True
        
        raise HTTPException(status_code=403, detail="Not authorized to access this thread")
    except HTTPException:
        raise
    except Exception as e:
        error_msg = str(e)
        if "cannot schedule new futures after shutdown" in error_msg or "connection is closed" in error_msg:
            raise HTTPException(
                status_code=503,
                detail="Server is shutting down"
            )
        else:
            raise HTTPException(
                status_code=500,
                detail=f"Error verifying thread access: {str(e)}"
            )


async def get_authorized_user_for_thread(
    thread_id: str,
    request: Request
) -> str:
    """
    FastAPI dependency that verifies JWT and authorizes thread access.
    
    Args:
        thread_id: The thread ID to authorize access for
        request: The FastAPI request object
        
    Returns:
        str: The authenticated and authorized user ID
        
    Raises:
        HTTPException: If authentication fails or user lacks thread access
    """
    from core.services.supabase import DBConnection
    
    # First, authenticate the user
    user_id = await verify_and_get_user_id_from_jwt(request)
    
    # Then, authorize thread access
    db = DBConnection()
    client = await db.client
    await verify_and_authorize_thread_access(client, thread_id, user_id)
    
    return user_id

async def get_authorized_user_for_agent(
    agent_id: str,
    request: Request
) -> tuple[str, dict]:
    """
    FastAPI dependency that verifies JWT and authorizes agent access.
    
    Args:
        agent_id: The agent ID to authorize access for
        request: The FastAPI request object
        
    Returns:
        tuple[str, dict]: The authenticated user ID and agent data
        
    Raises:
        HTTPException: If authentication fails or user lacks agent access
    """
    from core.services.supabase import DBConnection
    
    # First, authenticate the user
    user_id = await verify_and_get_user_id_from_jwt(request)
    
    # Then, authorize agent access and get agent data
    db = DBConnection()
    client = await db.client
    agent_data = await verify_and_get_agent_authorization(client, agent_id, user_id)
    
    return user_id, agent_data

class AuthorizedThreadAccess:
    """
    FastAPI dependency that combines authentication and thread authorization.
    
    Usage:
        @router.get("/threads/{thread_id}/messages")
        async def get_messages(
            thread_id: str,
            auth: AuthorizedThreadAccess = Depends()
        ):
            user_id = auth.user_id  # Authenticated and authorized user
    """
    def __init__(self, user_id: str):
        self.user_id = user_id

class AuthorizedAgentAccess:
    """
    FastAPI dependency that combines authentication and agent authorization.
    
    Usage:
        @router.get("/agents/{agent_id}/config")  
        async def get_agent_config(
            agent_id: str,
            auth: AuthorizedAgentAccess = Depends()
        ):
            user_id = auth.user_id       # Authenticated and authorized user
            agent_data = auth.agent_data # Agent data from authorization check
    """
    def __init__(self, user_id: str, agent_data: dict):
        self.user_id = user_id
        self.agent_data = agent_data

async def require_thread_access(
    thread_id: str,
    request: Request
) -> AuthorizedThreadAccess:
    """
    FastAPI dependency that verifies JWT and authorizes thread access.
    
    Args:
        thread_id: The thread ID from the path parameter
        request: The FastAPI request object
        
    Returns:
        AuthorizedThreadAccess: Object containing authenticated user_id
        
    Raises:
        HTTPException: If authentication fails or user lacks thread access
    """
    user_id = await get_authorized_user_for_thread(thread_id, request)
    return AuthorizedThreadAccess(user_id)

async def require_agent_access(
    agent_id: str,
    request: Request
) -> AuthorizedAgentAccess:
    """
    FastAPI dependency that verifies JWT and authorizes agent access.
    
    Args:
        agent_id: The agent ID from the path parameter
        request: The FastAPI request object
        
    Returns:
        AuthorizedAgentAccess: Object containing user_id and agent_data
        
    Raises:
        HTTPException: If authentication fails or user lacks agent access
    """
    user_id, agent_data = await get_authorized_user_for_agent(agent_id, request)
    return AuthorizedAgentAccess(user_id, agent_data)

# ============================================================================
# Sandbox Authorization Functions
# ============================================================================

async def verify_sandbox_access(client, sandbox_id: str, user_id: str):
    """
    Verify that a user has access to a specific sandbox by checking resource ownership and project permissions.
    
    This function implements account-based resource access control:
    - Find the resource by external_id (sandbox_id)
    - Check if user has access to the resource's account
    - Public projects: Allow access to anyone
    - Private projects: Only allow access to account members
    
    Args:
        client: The Supabase client
        sandbox_id: The sandbox ID (external_id) to check access for
        user_id: The user ID to check permissions for (required for all operations)
        
    Returns:
        dict: Project data containing sandbox information
        
    Raises:
        HTTPException: If the user doesn't have access to the project/sandbox or sandbox doesn't exist
    """
    from core.resources import ResourceService, ResourceType
    
    resource_service = ResourceService(client)
    
    # Find the resource by external_id
    resource = await resource_service.get_resource_by_external_id(sandbox_id, ResourceType.SANDBOX)
    
    if not resource:
        raise HTTPException(status_code=404, detail="Sandbox not found - no resource exists for this sandbox")
    
    resource_account_id = resource.get('account_id')
    
    # Find the project that uses this resource
    project_result = await client.table('projects').select('*').eq('sandbox_resource_id', resource['id']).execute()
    
    if not project_result.data or len(project_result.data) == 0:
        # Resource exists but no project uses it - check account access directly
        # Check if user is a member of the resource's account
        account_user_result = await client.schema('basejump').from_('account_user').select('account_role').eq('user_id', user_id).eq('account_id', resource_account_id).execute()
        
        if account_user_result.data and len(account_user_result.data) > 0:
            structlog.get_logger().debug("User has access to resource via account membership", sandbox_id=sandbox_id, account_id=resource_account_id)
            # Return resource data in project-like format for compatibility
            return {
                'project_id': None,
                'account_id': resource_account_id,
                'is_public': False,
                'sandbox': {
                    'id': sandbox_id,
                    **resource.get('config', {})
                }
            }
        
        raise HTTPException(status_code=404, detail="Sandbox not found - no project uses this sandbox")
    
    project_data = project_result.data[0]
    project_id = project_data.get('project_id')
    is_public = project_data.get('is_public', False)
    
    structlog.get_logger().debug(
        "Checking sandbox access via resource ownership",
        sandbox_id=sandbox_id,
        project_id=project_id,
        is_public=is_public,
        user_id=user_id,
        resource_account_id=resource_account_id
    )

    # Public projects: Allow access regardless of authentication
    if is_public:
        structlog.get_logger().debug("Allowing access to public project sandbox", project_id=project_id)
        return project_data
    
    # Check if user is an admin (admins have access to all sandboxes)
    admin_result = await client.table('user_roles').select('role').eq('user_id', user_id).execute()
    if admin_result.data and len(admin_result.data) > 0:
        role = admin_result.data[0].get('role')
        if role in ('admin', 'super_admin'):
            structlog.get_logger().debug("Admin access granted for sandbox", sandbox_id=sandbox_id, user_role=role)
            return project_data
    
    # Private projects: Verify the user is a member of the project's account
    account_id = project_data.get('account_id')
    if not account_id:
        raise HTTPException(status_code=500, detail="Project has no associated account")
    
    # Check if user is a member of the project's account
    account_user_result = await client.schema('basejump').from_('account_user').select('account_role').eq('user_id', user_id).eq('account_id', account_id).execute()
    
    if account_user_result.data and len(account_user_result.data) > 0:
        user_role = account_user_result.data[0].get('account_role')
        structlog.get_logger().debug(
            "User has access to private project sandbox", 
            project_id=project_id,
            user_role=user_role
        )
        return project_data
    
    structlog.get_logger().warning(
        "User denied access to private project sandbox",
        sandbox_id=sandbox_id,
        project_id=project_id,
        user_id=user_id,
        account_id=account_id
    )
    raise HTTPException(status_code=403, detail="Not authorized to access this project's sandbox")

async def verify_sandbox_access_optional(client, sandbox_id: str, user_id: Optional[str] = None):
    """
    Verify that a user has access to a specific sandbox by checking resource ownership and project permissions.
    This function supports optional authentication for read-only operations.
    
    This function implements account-based resource access control:
    - Public projects: Allow access to anyone (no authentication required)
    - Private projects: Require authentication and account membership
    
    Args:
        client: The Supabase client
        sandbox_id: The sandbox ID (external_id) to check access for
        user_id: The user ID to check permissions for. Can be None for public project access.
        
    Returns:
        dict: Project data containing sandbox information
        
    Raises:
        HTTPException: If the user doesn't have access to the project/sandbox or sandbox doesn't exist
    """
    from core.resources import ResourceService, ResourceType
    
    resource_service = ResourceService(client)
    
    # Find the resource by external_id
    resource = await resource_service.get_resource_by_external_id(sandbox_id, ResourceType.SANDBOX)
    
    if not resource:
        raise HTTPException(status_code=404, detail="Sandbox not found - no resource exists for this sandbox")
    
    # Find the project that uses this resource
    project_result = await client.table('projects').select('*').eq('sandbox_resource_id', resource['id']).execute()
    
    if not project_result.data or len(project_result.data) == 0:
        # Resource exists but no project uses it - check account access directly if user_id provided
        if user_id:
            resource_account_id = resource.get('account_id')
            account_user_result = await client.schema('basejump').from_('account_user').select('account_role').eq('user_id', user_id).eq('account_id', resource_account_id).execute()
            
            if account_user_result.data and len(account_user_result.data) > 0:
                structlog.get_logger().debug("User has access to resource via account membership", sandbox_id=sandbox_id, account_id=resource_account_id)
                return {
                    'project_id': None,
                    'account_id': resource_account_id,
                    'is_public': False,
                    'sandbox': {
                        'id': sandbox_id,
                        **resource.get('config', {})
                    }
                }
        
        raise HTTPException(status_code=404, detail="Sandbox not found - no project uses this sandbox")
    
    project_data = project_result.data[0]
    project_id = project_data.get('project_id')
    is_public = project_data.get('is_public', False)
    
    structlog.get_logger().debug(
        "Checking optional sandbox access via resource ownership",
        sandbox_id=sandbox_id,
        project_id=project_id,
        is_public=is_public,
        user_id=user_id
    )

    # Public projects: Allow access regardless of authentication
    if is_public:
        structlog.get_logger().debug("Allowing access to public project sandbox", project_id=project_id)
        return project_data
    
    # Private projects: Require authentication
    if not user_id:
        structlog.get_logger().warning(
            "Authentication required for private project sandbox access",
            project_id=project_id,
            sandbox_id=sandbox_id
        )
        raise HTTPException(status_code=401, detail="Authentication required for this private project")
    
    # Check if user is an admin (admins have access to all sandboxes)
    admin_result = await client.table('user_roles').select('role').eq('user_id', user_id).execute()
    if admin_result.data and len(admin_result.data) > 0:
        role = admin_result.data[0].get('role')
        if role in ('admin', 'super_admin'):
            structlog.get_logger().debug("Admin access granted for sandbox", sandbox_id=sandbox_id, user_role=role)
            return project_data
    
    # Verify the user is a member of the project's account
    account_id = project_data.get('account_id')
    if not account_id:
        raise HTTPException(status_code=500, detail="Project has no associated account")
    
    # Check if user is a member of the project's account
    account_user_result = await client.schema('basejump').from_('account_user').select('account_role').eq('user_id', user_id).eq('account_id', account_id).execute()
    
    if account_user_result.data and len(account_user_result.data) > 0:
        user_role = account_user_result.data[0].get('account_role')
        structlog.get_logger().debug(
            "User has access to private project sandbox", 
            project_id=project_id,
            user_role=user_role
        )
        return project_data
    
    structlog.get_logger().warning(
        "User denied access to private project sandbox",
        sandbox_id=sandbox_id,
        project_id=project_id,
        user_id=user_id,
        account_id=account_id
    )
    raise HTTPException(status_code=403, detail="Not authorized to access this project's sandbox")