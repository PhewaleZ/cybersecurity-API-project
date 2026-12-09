from sqlalchemy.ext.asyncio import AsyncSession
from database.db_functions import retrieve_all_logs, retrieve_user_by_username, retrieve_user_logs
from exc_helper.exc_helpers import internal_database_exc, missing_resource_exc

async def list_all_logs(db: AsyncSession):
    logs = await retrieve_all_logs(db=db)

    if logs is False:
        internal_database_exc()

    return [
        {
            "Log Data": log["data"],
            "Created At": log["timestamp"].isoformat(),
            #NOTE: "Log Subject ID" represents the individual who triggered the loggin
            "Log Subject ID": str(log["user_id"]),
            "Log ID": str(log["log_id"]),
        }
        for log in logs
    ]

async def list_user_logs(db:AsyncSession, target_username:str):
    user = await retrieve_user_by_username(db=db, username=target_username)

    if user is None:
        missing_resource_exc()

    if user is False:
        internal_database_exc()

    logs = await retrieve_user_logs(db=db, target_userid=str(user.id))

    if logs is False:
        internal_database_exc()

    return [
            {
                "Log Data": log["data"],
                "Created At": log["timestamp"].isoformat(),
                #NOTE: "Log Subject ID" represents the individual who triggered the loggin
                "Log Subject ID": str(log["user_id"]),
                "Log ID": str(log["log_id"]),
            }
            for log in logs
        ]