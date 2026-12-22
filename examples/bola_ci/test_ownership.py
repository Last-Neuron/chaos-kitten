import pytest
from app import app
from fastapi.testclient import TestClient

client = TestClient(app)
ASHA = {"Authorization": "Bearer asha-token"}
BEN = {"Authorization": "Bearer ben-token"}


@pytest.mark.parametrize(
    ("order_id", "user", "expected"),
    [
        (1041, ASHA, 200),  # your own order
        (1041, BEN, 404),  # someone else's
        (1042, BEN, 200),
        (1042, ASHA, 404),
    ],
)
def test_only_the_owner_can_read_an_order(order_id, user, expected):
    assert client.get(f"/orders/{order_id}", headers=user).status_code == expected


def test_signed_out_is_refused():
    assert client.get("/orders/1041").status_code in (401, 403)
