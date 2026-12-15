"""Standardized error response envelope.

Every error response (validation failures, domain errors, HTTP errors,
unexpected 500s) uses this shape so clients can handle failures uniformly.
"""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ErrorBody(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    code: str = Field(examples=["not_found"])
    message: str = Field(examples=["Resource not found"])
    details: dict[str, Any] | list[dict[str, Any]] | None = None


class ErrorResponse(BaseModel):
    error: ErrorBody
    request_id: str | None = None
