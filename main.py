from typing import Annotated

from auth import require_level
from fastapi import Depends, FastAPI
from pydantic import BaseModel, PositiveInt

app = FastAPI()


class Transfer(BaseModel):
    to: str
    amount: PositiveInt


@app.get("/transactions")
def list_transactions(claims: Annotated[dict, Depends(require_level(1))]):
    return {"acr": claims["acr"], "transactions": [{"to": "Sato", "amount": 3000}]}


@app.post("/transfers")
def create_transfer(body: Transfer, claims: Annotated[dict, Depends(require_level(4, max_age=300))]):
    return {"acr": claims["acr"], "amr": claims["amr"], "to": body.to, "amount": body.amount}
