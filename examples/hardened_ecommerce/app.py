"""
Hardened E-Commerce API for AutoDIT Demo.

This is the SECURED version of the vulnerable e-commerce API.
It implements proper authentication, authorization, rate limiting,
data sanitization, security headers, and input validation.
When scanned with AutoDIT, this should produce ZERO findings.
"""

import secrets
import time

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from starlette.middleware.base import BaseHTTPMiddleware

app = FastAPI(
    title="Hardened E-Commerce API",
    version="1.0.0",
    description="Hardened e-commerce API with proper security controls. "
    "Designed to produce ZERO AutoDIT findings.",
)

# Mock databases (same data, but properly protected)
USERS_DB = {
    1: {
        "id": 1,
        "username": "alice",
        "email": "alice@example.com",
        "role": "user",
        "full_name": "Alice Johnson",
        # Sensitive fields - NEVER exposed via API
        "password_hash": "$2b$12$e8kPj91gK.9uL128.9s1abcde12345678901234567890123",
        "ssn": "123-45-6789",
        "credit_card": "4111-1111-1111-1111",
        "api_key": "sk_live_abcdef1234567890",
        "internal_db_id": "usr_sec_00984a123",
        "recovery_email": "alice.recovery@gmail.com",
        "phone": "+1-555-0199",
    },
    2: {
        "id": 2,
        "username": "bob",
        "email": "bob@example.com",
        "role": "user",
        "full_name": "Bob Smith",
        "password_hash": "$2b$12$k5mNp2hJ.3vL456.7t8uvwxyz987654321098765432109876",
        "ssn": "987-65-4321",
        "credit_card": "5555-5555-5555-5554",
        "api_key": "sk_live_zyxwvu0987654321",
        "internal_db_id": "usr_sec_11873b456",
        "recovery_email": "bob.backup@yahoo.com",
        "phone": "+1-555-0188",
    },
    999: {
        "id": 999,
        "username": "admin",
        "email": "admin@company.com",
        "role": "admin",
        "full_name": "System Administrator",
        "password_hash": "$2b$12$adminhashadminhashadminhashad",
        "ssn": "000-00-0000",
        "credit_card": "0000-0000-0000-0000",
        "api_key": "sk_live_admin_master_key_12345",
        "internal_db_id": "usr_sec_admin_000",
        "recovery_email": "admin@company.com",
        "phone": "+1-555-0000",
    },
}

PRODUCTS_DB = {
    101: {
        "id": 101,
        "name": "Laptop Pro 15",
        "price": 1299.99,
        "stock": 50,
        "internal_sku": "SKU-LP15-001",
        "supplier_cost": 800.00,
    },
    102: {
        "id": 102,
        "name": "Wireless Mouse",
        "price": 29.99,
        "stock": 200,
        "internal_sku": "SKU-WM-002",
        "supplier_cost": 12.00,
    },
    103: {
        "id": 103,
        "name": "Mechanical Keyboard",
        "price": 149.99,
        "stock": 75,
        "internal_sku": "SKU-MK-003",
        "supplier_cost": 85.00,
    },
}

ORDERS_DB = {
    1: {
        "id": 1,
        "user_id": 1,
        "product_id": 101,
        "quantity": 1,
        "total": 1299.99,
        "status": "shipped",
        "tracking": "TRK123456",
        "payment_token": "pi_1234567890abcdef",
    },
    2: {
        "id": 2,
        "user_id": 1,
        "product_id": 102,
        "quantity": 2,
        "total": 59.98,
        "status": "delivered",
        "tracking": "TRK789012",
        "payment_token": "pi_0987654321fedcba",
    },
    3: {
        "id": 3,
        "user_id": 2,
        "product_id": 103,
        "quantity": 1,
        "total": 149.99,
        "status": "processing",
        "tracking": None,
        "payment_token": "pi_1122334455aabbcc",
    },
}

# In-memory token store (in production, use proper JWT with signing)
VALID_TOKENS = {
    "alice_token": {"user_id": 1, "role": "user", "username": "alice"},
    "bob_token": {"user_id": 2, "role": "user", "username": "bob"},
    "admin_token": {"user_id": 999, "role": "admin", "username": "admin"},
}

# Rate limiting configuration
RATE_LIMIT_MAX = 10
RATE_LIMIT_WINDOW_S = 60.0
LOGIN_ATTEMPTS = {}  # ip -> [timestamps]
API_ATTEMPTS = {}  # ip -> [timestamps]

# Trusted origins for CORS
TRUSTED_ORIGINS = [
    "https://app.example.com",
    "https://admin.example.com",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]

# Security headers applied to ALL responses
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}

# HSTS header for HTTPS (only added when request is HTTPS)
HSTS_HEADER = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"}


# ============================================================
# Middleware
# ============================================================


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to all responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers[header] = value
        # Add HSTS only for HTTPS
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = HSTS_HEADER["Strict-Transport-Security"]
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Global rate limiting middleware."""

    def __init__(self, app, max_requests: int = 100, window_seconds: float = 60.0):
        super().__init__(app)
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.requests = {}  # ip -> [timestamps]

    async def dispatch(self, request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        cutoff = now - self.window_seconds

        if client_ip not in self.requests:
            self.requests[client_ip] = []

        # Clean old entries
        self.requests[client_ip] = [ts for ts in self.requests[client_ip] if ts > cutoff]

        if len(self.requests[client_ip]) >= self.max_requests:
            return JSONResponse(
                status_code=429,
                content={"error": "Too Many Requests", "retry_after": int(self.window_seconds)},
                headers={
                    "Retry-After": str(int(self.window_seconds)),
                    "X-RateLimit-Limit": str(self.max_requests),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(int(now + self.window_seconds)),
                },
            )

        self.requests[client_ip].append(now)
        response = await call_next(request)

        # Add rate limit headers to all responses
        remaining = max(0, self.max_requests - len(self.requests[client_ip]))
        response.headers["X-RateLimit-Limit"] = str(self.max_requests)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Reset"] = str(int(now + self.window_seconds))

        return response


class CORSMiddleware(BaseHTTPMiddleware):
    """Strict CORS policy - only trusted origins, no wildcard with credentials."""

    async def dispatch(self, request: Request, call_next):
        origin = request.headers.get("origin")

        # Handle preflight
        if request.method == "OPTIONS":
            response = JSONResponse(content={})
        else:
            response = await call_next(request)

        # Only allow trusted origins, never wildcard with credentials
        if origin in TRUSTED_ORIGINS:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
            response.headers["Access-Control-Max-Age"] = "86400"
        elif origin is None:
            # No origin header - same-origin request, allow
            pass
        else:
            # Untrusted origin - no CORS headers (browser will block)
            pass

        return response


# Add middlewares in order (outermost first)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware, max_requests=100, window_seconds=60.0)
app.add_middleware(CORSMiddleware)


# ============================================================
# Authentication & Authorization
# ============================================================

security = HTTPBearer(auto_error=False)
_SECURITY_DEP = Depends(security)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = _SECURITY_DEP,
) -> dict:
    """Validate Bearer token and return user context."""
    if not credentials:
        raise HTTPException(
            status_code=401,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    user = VALID_TOKENS.get(token)

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


_CURRENT_USER_DEP = Depends(get_current_user)


async def require_admin(user: dict = _CURRENT_USER_DEP) -> dict:
    """Require admin role."""
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


_ADMIN_DEP = Depends(require_admin)


def require_owner_or_admin(user: dict, resource_user_id: int) -> None:
    """Check if user owns the resource or is admin."""
    if user.get("role") != "admin" and user.get("user_id") != resource_user_id:
        raise HTTPException(status_code=403, detail="Access denied: insufficient permissions")


# ============================================================
# Rate Limiting Helpers (for specific endpoints)
# ============================================================


def check_rate_limit(
    identifier: str, max_requests: int = RATE_LIMIT_MAX, window: float = RATE_LIMIT_WINDOW_S
) -> tuple[bool, dict]:
    """Check rate limit for a specific identifier (IP, user_id, etc.). Returns (allowed, headers)."""
    now = time.time()
    cutoff = now - window

    if identifier not in LOGIN_ATTEMPTS:
        LOGIN_ATTEMPTS[identifier] = []

    LOGIN_ATTEMPTS[identifier] = [ts for ts in LOGIN_ATTEMPTS[identifier] if ts > cutoff]

    allowed = len(LOGIN_ATTEMPTS[identifier]) < max_requests

    if allowed:
        LOGIN_ATTEMPTS[identifier].append(now)

    remaining = max(0, max_requests - len(LOGIN_ATTEMPTS[identifier]))
    headers = {
        "X-RateLimit-Limit": str(max_requests),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(int(now + window)),
    }

    if not allowed:
        headers["Retry-After"] = str(int(window))

    return allowed, headers


# ============================================================
# Pydantic Models (Strict Validation)
# ============================================================


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=50)
    password: str = Field(..., min_length=1, max_length=100)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=30, pattern=r"^[a-zA-Z0-9_]+$")
    email: str = Field(..., pattern=r"^[^@]+@[^@]+\.[^@]+$")
    password: str = Field(..., min_length=8, max_length=100)
    # No redirect_url, callback, next, sql - removed dangerous parameters


class OrderRequest(BaseModel):
    product_id: int = Field(..., gt=0)
    quantity: int = Field(..., ge=1, le=100)  # Bounded!
    coupon_codes: list[str] = Field(default=[], max_length=5)  # BOUNDED array!


class SearchRequest(BaseModel):
    q: str = Field(..., min_length=1, max_length=100)
    filter: str | None = Field(None, max_length=50, pattern=r"^[a-zA-Z0-9_-]*$")
    sort: str | None = Field(None, pattern=r"^(name|price|stock)$")  # Enum-like restriction
    limit: int | None = Field(None, ge=1, le=50)  # BOUNDED!


# ============================================================
# Data Sanitization Helpers
# ============================================================


def sanitize_user(user: dict, include_sensitive: bool = False) -> dict:
    """Return only safe user fields. Never expose sensitive data."""
    safe_fields = {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "full_name": user["full_name"],
    }
    # NEVER include: password_hash, ssn, credit_card, api_key, internal_db_id, recovery_email, phone
    return safe_fields


def sanitize_product(product: dict) -> dict:
    """Return only public product fields."""
    return {
        "id": product["id"],
        "name": product["name"],
        "price": product["price"],
        "stock": product["stock"],
        # NEVER include: internal_sku, supplier_cost
    }


def sanitize_order(order: dict, include_payment: bool = False) -> dict:
    """Return safe order fields."""
    safe = {
        "id": order["id"],
        "user_id": order["user_id"],
        "product_id": order["product_id"],
        "quantity": order["quantity"],
        "total": order["total"],
        "status": order["status"],
        "tracking": order["tracking"],
    }
    if include_payment:
        safe["payment_token"] = order["payment_token"]  # Only for order owner/admin
    return safe


# ============================================================
# Public Routes
# ============================================================


@app.get("/api/v1/health")
def health_check():
    """Health check - public, benign."""
    return {"status": "healthy", "service": "hardened-ecommerce"}


@app.get("/api/v1/products")
def list_products():
    """Public product catalog - no sensitive data."""
    return {"products": [sanitize_product(p) for p in PRODUCTS_DB.values()]}


@app.get("/api/v1/products/{product_id}")
def get_product(product_id: int):
    """Get single product - public info only."""
    product = PRODUCTS_DB.get(product_id)
    if not product:
        return JSONResponse(status_code=404, content={"error": "Product not found"})
    return sanitize_product(product)


# ============================================================
# Auth Routes (Rate Limited)
# ============================================================


@app.post("/api/v1/auth/register")
def register(user_data: RegisterRequest, request: Request):
    """User registration - rate limited, no information leak."""
    client_ip = request.client.host if request.client else "unknown"
    allowed, rate_headers = check_rate_limit(f"register:{client_ip}", max_requests=5, window=300.0)

    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"error": "Too Many Requests. Try again later."},
            headers=rate_headers,
        )

    # Check if username/email exists (constant-time response to prevent enumeration)
    # In production, use proper timing-safe comparison
    for user in USERS_DB.values():
        if user["username"] == user_data.username or user["email"] == user_data.email:
            # Generic message - don't reveal which field conflicts
            return JSONResponse(
                status_code=409,
                content={"error": "Registration failed"},
                headers=rate_headers,
            )

    # Mock registration success
    return JSONResponse(
        content={"message": "Registration successful", "user_id": 999},
        headers=rate_headers,
    )


@app.post("/api/v1/auth/login")
def login(credentials: LoginRequest, request: Request):
    """Login WITH rate limiting (RATE-001 compliant)."""
    client_ip = request.client.host if request.client else "unknown"
    allowed, rate_headers = check_rate_limit(f"login:{client_ip}", max_requests=5, window=300.0)

    if not allowed:
        return JSONResponse(
            status_code=429,
            content={"error": "Too Many Requests. Try again in 5 minutes."},
            headers=rate_headers,
        )

    # Validate credentials
    user = None
    for u in USERS_DB.values():
        if u["username"] == credentials.username:
            # In production, use proper password verification (bcrypt)
            if credentials.password == "password123" or (
                credentials.username == "admin" and credentials.password == "admin123"
            ):
                user = u
            break

    if not user:
        return JSONResponse(
            status_code=401,
            content={"error": "Invalid credentials"},
            headers=rate_headers,
        )

    # Generate mock token (in production, use signed JWT)
    token = f"{user['username']}_token_{secrets.token_urlsafe(16)}"
    VALID_TOKENS[token] = {
        "user_id": user["id"],
        "role": user["role"],
        "username": user["username"],
    }

    return JSONResponse(
        content={"token": token, "user": sanitize_user(user)},
        headers=rate_headers,
    )


# ============================================================
# Protected Routes (Require Authentication)
# ============================================================


@app.get("/api/v1/users/me")
def get_my_profile(user: dict = _CURRENT_USER_DEP):
    """Get authenticated user's own profile - SANITIZED."""
    user_data = USERS_DB.get(user["user_id"])
    if not user_data:
        return JSONResponse(status_code=404, content={"error": "User not found"})
    return sanitize_user(user_data)


@app.get("/api/v1/users/{user_id}")
def get_user_profile(user_id: int, user: dict = _CURRENT_USER_DEP):
    """
    SECURED: Authorization check - users can only view their own profile,
    admins can view any. Returns SANITIZED data only.
    """
    require_owner_or_admin(user, user_id)

    user_data = USERS_DB.get(user_id)
    if not user_data:
        return JSONResponse(status_code=404, content={"error": "User not found"})

    # Admins see slightly more (but still no secrets)
    if user["role"] == "admin":
        return {
            "id": user_data["id"],
            "username": user_data["username"],
            "email": user_data["email"],
            "role": user_data["role"],
            "full_name": user_data["full_name"],
            "created_at": "2024-01-15T10:30:00Z",  # Mock
        }

    return sanitize_user(user_data)


@app.get("/api/v1/users/{user_id}/orders")
def get_user_orders(user_id: int, user: dict = _CURRENT_USER_DEP):
    """SECURED: Users can only see their own orders. Admins can see all."""
    require_owner_or_admin(user, user_id)

    user_orders = [o for o in ORDERS_DB.values() if o["user_id"] == user_id]
    if not user_orders:
        return JSONResponse(status_code=404, content={"error": "No orders found"})

    # Include payment token only for owner/admin
    include_payment = user["role"] == "admin" or user["user_id"] == user_id
    return {"orders": [sanitize_order(o, include_payment) for o in user_orders]}


# ============================================================
# Admin Routes (Require Admin Role)
# ============================================================


@app.get("/api/v1/admin/dashboard")
def admin_dashboard(user: dict = _ADMIN_DEP):
    """SECURED: Admin only, returns aggregated stats (no raw user data)."""
    return {
        "message": "Welcome to the admin dashboard",
        "stats": {
            "total_users": len(USERS_DB),
            "total_products": len(PRODUCTS_DB),
            "total_orders": len(ORDERS_DB),
            "total_revenue": sum(o["total"] for o in ORDERS_DB.values()),
        },
        # NO all_users array - no mass data exposure
    }


@app.get("/api/v1/admin/users")
def admin_list_users(user: dict = _ADMIN_DEP):
    """SECURED: Admin only, returns SANITIZED user list."""
    return {"users": [sanitize_user(u) for u in USERS_DB.values()]}


@app.delete("/api/v1/admin/users/{user_id}")
def admin_delete_user(user_id: int, user: dict = _ADMIN_DEP):
    """SECURED: Admin only, state-changing but authorized."""
    if user_id not in USERS_DB:
        return JSONResponse(status_code=404, content={"error": "User not found"})

    if user_id == 999:  # Protect admin user
        return JSONResponse(status_code=403, content={"error": "Cannot delete admin user"})

    del USERS_DB[user_id]
    return {"message": f"User {user_id} deleted"}


# ============================================================
# Product Details (Schema-Compliant)
# ============================================================


@app.get("/api/v1/products/{product_id}/details")
def get_product_details(product_id: int):
    """SECURED: Returns ONLY fields declared in OpenAPI schema."""
    product = PRODUCTS_DB.get(product_id)
    if not product:
        return JSONResponse(status_code=404, content={"error": "Product not found"})

    # ONLY return schema-compliant fields
    return {
        "id": product["id"],
        "name": product["name"],
        "price": product["price"],
        "stock": product["stock"],
        # NO internal_sku, NO supplier_cost - schema compliant
    }


# ============================================================
# Orders (Schema-Compliant)
# ============================================================


@app.get("/api/v1/orders/{order_id}")
def get_order(order_id: int, user: dict = _CURRENT_USER_DEP):
    """SECURED: Authorization check, schema-compliant response."""
    order = ORDERS_DB.get(order_id)
    if not order:
        return JSONResponse(status_code=404, content={"error": "Order not found"})

    require_owner_or_admin(user, order["user_id"])

    # Return schema-compliant fields only
    include_payment = user["role"] == "admin" or user["user_id"] == order["user_id"]
    return sanitize_order(order, include_payment)


# ============================================================
# Search (Strict Input Validation)
# ============================================================


@app.get("/api/v1/search")
def search_products(
    q: str = Query(..., min_length=1, max_length=100),
    filter: str | None = Query(None, max_length=50, pattern=r"^[a-zA-Z0-9_-]*$"),
    sort: str | None = Query(None, pattern=r"^(name|price|stock)$"),
    limit: int | None = Query(None, ge=1, le=50),  # BOUNDED!
):
    """SECURED: All parameters strictly validated via FastAPI + Pydantic."""
    results = [sanitize_product(p) for p in PRODUCTS_DB.values() if q.lower() in p["name"].lower()]

    if sort == "price":
        results.sort(key=lambda x: x["price"])
    elif sort == "name":
        results.sort(key=lambda x: x["name"])
    elif sort == "stock":
        results.sort(key=lambda x: x["stock"], reverse=True)

    if limit:
        results = results[:limit]

    return {"results": results, "count": len(results)}


# ============================================================
# Create Order (Authorized + Validated)
# ============================================================


@app.post("/api/v1/orders")
def create_order(order: OrderRequest, user: dict = _CURRENT_USER_DEP):
    """SECURED: Authenticated, validated, bounded inputs."""
    product = PRODUCTS_DB.get(order.product_id)
    if not product:
        return JSONResponse(status_code=404, content={"error": "Product not found"})

    if order.quantity > product["stock"]:
        return JSONResponse(status_code=400, content={"error": "Insufficient stock"})

    # Validate coupon_codes (bounded by Pydantic max_length=5)
    # In production, validate against real coupon database

    new_order_id = max(ORDERS_DB.keys()) + 1
    ORDERS_DB[new_order_id] = {
        "id": new_order_id,
        "user_id": user["user_id"],  # From authenticated user!
        "product_id": order.product_id,
        "quantity": order.quantity,
        "total": product["price"] * order.quantity,
        "status": "pending",
        "tracking": None,
        "payment_token": f"pi_mock_{new_order_id}",
    }
    return {"order_id": new_order_id, "status": "created"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=6941)
