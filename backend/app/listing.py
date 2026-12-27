from fastapi import HTTPException
from sqlalchemy import func, select


def get_or_404(db, model, item_id):
    item = db.get(model, item_id)
    if item is None:
        raise HTTPException(404, f"{model.__name__} not found.")
    return item


def paginate(db, response, statement, column, order, offset, limit):
    total = db.scalar(select(func.count()).select_from(statement.subquery()))
    response.headers["X-Total-Count"] = str(total)
    direction = column.desc() if order == "desc" else column.asc()
    statement = statement.order_by(direction).offset(offset).limit(limit)
    return db.scalars(statement).all()
