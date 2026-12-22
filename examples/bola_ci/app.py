"""A small orders API with one missing check, for docs/guides/bola-in-ci.md.

BROKEN=1 leaves the ownership check out; anything else is the fixed version.
Run it: uvicorn app:app --port 8000
"""

import os
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

app = FastAPI(title="Orders API")
bearer = HTTPBearer()

USERS = {"asha-token": "asha", "ben-token": "ben"}
ORDERS = {
    1041: {"id": 1041, "owner": "asha", "address": "12 Park Street, Kolkata"},
    1042: {"id": 1042, "owner": "ben", "address": "4 Lake Road, Mumbai"},
}


def current_user(
    auth: Annotated[HTTPAuthorizationCredentials, Depends(bearer)],
) -> str:
    user = USERS.get(auth.credentials)
    if user is None:
        raise HTTPException(401, "Unknown token")
    return user


User = Annotated[str, Depends(current_user)]


@app.get("/me")
def me(user: User) -> dict:
    return {"username": user}


@app.get("/orders")
def list_orders(user: User) -> list[dict]:
    return [order for order in ORDERS.values() if order["owner"] == user]


@app.get("/orders/{order_id}")
def get_order(
    order_id: Annotated[int, Path(examples=[1041])],
    user: User,
) -> dict:
    order = ORDERS.get(order_id)
    broken = os.environ.get("BROKEN") == "1"
    if order is None or (order["owner"] != user and not broken):
        raise HTTPException(404, "No such order")
    return order
