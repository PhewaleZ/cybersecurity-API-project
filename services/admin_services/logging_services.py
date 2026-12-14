from sqlalchemy.ext.asyncio import AsyncSession
from database.db_functions import retrieve_all_logs, retrieve_user_by_username, retrieve_user_logs
from exc_helper.exc_helpers import internal_database_exc, missing_resource_exc
from collections.abc import Mapping
from typing import Any, cast
from database.db_schema import User

async def list_all_logs(db: AsyncSession) -> list[dict]:
    logs_list = []
    logs = await retrieve_all_logs(db=db)

    if logs[0] is False:
        internal_database_exc()

    for log in logs[1]:
        assert isinstance(log, dict)
        logs_list.append({
            "Log Data":log.get("data"),
            "Created At": log.get("timestamp"),
            #NOTE: "Log Subject ID" represents the individual who triggered the loggin
            "Log Subject ID" :log.get("user_id"),
            "Log ID": log.get("log_id")
        })

    return logs_list

async def list_user_logs(db:AsyncSession, target_username:str) -> list[dict]:
    logs_list = []
    user = await retrieve_user_by_username(db=db, username=target_username)

    if not user[0]:
        if user[1] == "NOT_FOUND_ERROR":
            missing_resource_exc()

        if user[1] == "DATABASE_ERROR":
            internal_database_exc()

    assert isinstance(user[1], User)
    logs = await retrieve_user_logs(db=db, target_userid=str(user[1].id))

    if logs[0] is False:
        internal_database_exc()

    for log in logs[1]:
        assert isinstance(log, dict)
        logs_list.append({
            "Log Data":log.get("data"),
            "Created At": log.get("timestamp"),
            #NOTE: "Log Subject ID" represents the individual who triggered the loggin
            "Log Subject ID" :log.get("user_id"),
            "Log ID": log.get("log_id")
        })

    return logs_list