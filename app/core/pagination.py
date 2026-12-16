"""Page query parameters and the page answer shared by every list endpoint."""
from dataclasses import dataclass

from fastapi import Query

MAX_PAGE_SIZE = 100


@dataclass(frozen=True)
class PageParams:
    page: int
    page_size: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def page_params(page: int = Query(1, ge=1, le=100_000),
                pageSize: int = Query(20, ge=1, le=MAX_PAGE_SIZE)) -> PageParams:  # noqa: N803 (API name)
    return PageParams(page=page, page_size=pageSize)


def page_out(items: list, params: PageParams, total: int) -> dict:
    return {"items": items, "page": params.page, "pageSize": params.page_size, "total": total}
