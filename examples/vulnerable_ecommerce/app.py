"""
Vulnerable E-Commerce API for AutoDIT Demo.

This API intentionally contains multiple vulnerability classes to demonstrate
AutoDIT's detection capabilities. NEVER deploy this to production.
"""

import time

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

app = FastAPI(
    title="Vulnerable E-Commerce API",
    version="1.0.0",
    description="Deliberately vulnerable e-commerce API for AutoDIT demonstration. "
    "Contains BOLA, excessive data exposure, missing rate limits, "
    "permissive CORS, missing security headers, and unvalidated inputs.",
)

# Mock databases
USERS_DB = {
    1: {
        "id": 1,
        "username": "alice",
        "email": "alice@example.com",
        "role": "user",
        "full_name": "Alice Johnson",
        # Sensitive fields that should NEVER be exposed:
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

# In-memory rate limit tracking for vulnerable login (NO rate limiting)
LOGIN_ATTEMPTS = []


# CORS: Intentionally permissive - reflects any origin with credentials
@app.middleware("http")
async def add_cors_headers(request: Request, call_next):
    origin = request.headers.get("origin", "*")
    response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = origin
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Access-Control-Allow-Methods"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "*"
    return response


# ============================================================
# Pydantic Models
# ============================================================


class LoginRequest(BaseModel):
    username: str | None = None
    password: str | None = None


class RegisterRequest(BaseModel):
    username: str
    email: str
    password: str
    # Unconstrained sensitive parameter names (INPUT-001)
    redirect_url: str | None = None
    callback: str | None = None
    next: str | None = None
    sql: str | None = None  # Intentionally dangerous parameter name


class OrderRequest(BaseModel):
    product_id: int
    quantity: int = Field(ge=1)
    # Unbounded array (INPUT-001)
    coupon_codes: list[str] = []


class SearchRequest(BaseModel):
    q: str
    # allowReserved equivalent - unconstrained
    filter: str | None = None


# ============================================================
# Public Routes (No Auth Required)
# ============================================================


@app.get("/api/v1/health")
def health_check():
    """Health check endpoint - benign, should not trigger findings."""
    return {"status": "healthy", "service": "vulnerable-ecommerce"}


@app.get("/api/v1/products")
def list_products():
    """Public product catalog - no auth, no sensitive data."""
    return {
        "products": [
            {"id": k, "name": v["name"], "price": v["price"]} for k, v in PRODUCTS_DB.items()
        ]
    }


@app.get("/api/v1/products/{product_id}")
def get_product(product_id: int):
    """Get single product details."""
    product = PRODUCTS_DB.get(product_id)
    if not product:
        return JSONResponse(status_code=404, content={"error": "Product not found"})
    return {
        "id": product["id"],
        "name": product["name"],
        "price": product["price"],
        "stock": product["stock"],
    }


@app.post("/api/v1/auth/register")
def register(user_data: RegisterRequest):
    """User registration - intentionally exposes whether email exists."""
    # Check if email exists (information leak)
    for user in USERS_DB.values():
        if user["email"] == user_data.email:
            return JSONResponse(
                status_code=409, content={"error": "Email already registered", "field": "email"}
            )
    return {"message": "Registration successful (mock)", "user_id": 999}


@app.post("/api/v1/auth/login")
def login(credentials: LoginRequest):
    """VULNERABLE: Login with NO rate limiting (RATE-001)."""
    LOGIN_ATTEMPTS.append(time.time())

    if credentials and credentials.username == "admin" and credentials.password == "admin123":
        return {
            "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.admin_token",
            "user": {"id": 999, "role": "admin"},
        }

    for user in USERS_DB.values():
        if user["username"] == credentials.username and credentials.password == "password123":
            return {
                "token": f"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{user['username']}_token",
                "user": {"id": user["id"], "role": user["role"]},
            }

    return JSONResponse(status_code=401, content={"error": "Invalid credentials"})


# ============================================================
# VULNERABLE: Broken Authentication / Authorization (AUTH-001)
# ============================================================


@app.get("/api/v1/users/{user_id}")
def get_user_profile(user_id: int):
    """
    VULNERABLE: BOLA/IDOR - Returns FULL user object including sensitive data
    without checking if the requester is authorized to view this user.
    Also triggers DATA-001 (excessive data exposure).
    """
    user = USERS_DB.get(user_id)
    if not user:
        return JSONResponse(status_code=404, content={"error": "User not found"})
    # Returns ENTIRE user object including password_hash, ssn, credit_card, api_key, etc.
    return user


@app.get("/api/v1/users/{user_id}/orders")
def get_user_orders(user_id: int):
    """
    VULNERABLE: BOLA/IDOR - Returns orders for ANY user_id without authorization check.
    Also exposes payment_token (sensitive data).
    """
    user_orders = [o for o in ORDERS_DB.values() if o["user_id"] == user_id]
    if not user_orders:
        return JSONResponse(status_code=404, content={"error": "No orders found"})
    return {"orders": user_orders}


@app.get("/api/v1/admin/dashboard")
def admin_dashboard(request: Request):
    """
    VULNERABLE: Broken Authentication (AUTH-001) - Returns 200 OK WITHOUT any auth check.
    Also missing security headers (HEADERS-001) and no rate limit (RATE-001).
    """
    return {
        "message": "Welcome to the admin dashboard",
        "stats": {
            "total_users": len(USERS_DB),
            "total_products": len(PRODUCTS_DB),
            "total_orders": len(ORDERS_DB),
            "total_revenue": sum(o["total"] for o in ORDERS_DB.values()),
        },
        "all_users": list(USERS_DB.values()),  # MASSIVE data exposure
    }


@app.get("/api/v1/admin/users")
def admin_list_users(request: Request):
    """VULNERABLE: Admin endpoint without auth - returns all users with sensitive data."""
    return {"users": list(USERS_DB.values())}


@app.delete("/api/v1/admin/users/{user_id}")
def admin_delete_user(user_id: int, request: Request):
    """VULNERABLE: State-changing admin endpoint without auth."""
    if user_id in USERS_DB:
        del USERS_DB[user_id]
        return {"message": f"User {user_id} deleted"}
    return JSONResponse(status_code=404, content={"error": "User not found"})


# ============================================================
# VULNERABLE: Excessive Data Exposure (DATA-001) via schema mismatch
# ============================================================


@app.get("/api/v1/products/{product_id}/details")
def get_product_details(product_id: int):
    """
    VULNERABLE: Returns internal fields not in OpenAPI schema (supplier_cost, internal_sku).
    Triggers DATA-001 schema diff detection.
    """
    product = PRODUCTS_DB.get(product_id)
    if not product:
        return JSONResponse(status_code=404, content={"error": "Product not found"})
    return product  # Returns supplier_cost and internal_sku which are not in schema


@app.get("/api/v1/orders/{order_id}")
def get_order(order_id: int):
    """
    VULNERABLE: Returns payment_token (sensitive) and exposes other user's orders
    without authorization (BOLA).
    """
    order = ORDERS_DB.get(order_id)
    if not order:
        return JSONResponse(status_code=404, content={"error": "Order not found"})
    return order  # Includes payment_token


# ============================================================
# VULNERABLE: Unvalidated Input Parameters (INPUT-001)
# ============================================================


@app.get("/api/v1/search")
def search_products(
    q: str, filter: str | None = None, sort: str | None = None, limit: int | None = None
):
    """
    VULNERABLE: OpenAPI spec will declare these without proper constraints:
    - Unbounded `limit` parameter
    - `filter` with allowReserved-like behavior
    - `sort` accepting arbitrary field names (potential injection)
    """
    results = [p for p in PRODUCTS_DB.values() if q.lower() in p["name"].lower()]
    if limit:
        results = results[:limit]
    return {"results": results, "count": len(results)}


@app.post("/api/v1/orders")
def create_order(order: OrderRequest, authorization: str | None = Header(None)):
    """
    VULNERABLE:
    - Unbounded `coupon_codes` array (INPUT-001)
    - No auth check for order creation
    - `redirect_url` equivalent in register
    """
    product = PRODUCTS_DB.get(order.product_id)
    if not product:
        return JSONResponse(status_code=404, content={"error": "Product not found"})

    if order.quantity > product["stock"]:
        return JSONResponse(status_code=400, content={"error": "Insufficient stock"})

    # Mock order creation
    new_order_id = max(ORDERS_DB.keys()) + 1
    ORDERS_DB[new_order_id] = {
        "id": new_order_id,
        "user_id": 1,  # Hardcoded - no auth context
        "product_id": order.product_id,
        "quantity": order.quantity,
        "total": product["price"] * order.quantity,
        "status": "pending",
        "tracking": None,
        "payment_token": f"pi_mock_{new_order_id}",
    }
    return {"order_id": new_order_id, "status": "created"}


# ============================================================
# VULNERABLE: CORS misconfiguration demonstrated via middleware above
# ============================================================

# The CORS middleware at the top intentionally:
# - Reflects ANY origin (Access-Control-Allow-Origin: <request-origin>)
# - Allows credentials (Access-Control-Allow-Credentials: true)
# This triggers CORS-001

# ============================================================
# VULNERABLE: Missing Security Headers (HEADERS-001)
# ============================================================

# No middleware adds:
# - X-Content-Type-Options: nosniff
# - Cache-Control: no-store (on authenticated routes)
# - Strict-Transport-Security (on HTTPS)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=6940)
