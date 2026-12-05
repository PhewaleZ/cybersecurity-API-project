from sqlalchemy.ext.asyncio import AsyncSession
from database.db_functions import retrieve_all_logs, retrieve_user_by_username, retrieve_user_logs
from fastapi import HTTPException

async def list_all_logs(db: AsyncSession):
    logs = await retrieve_all_logs(db=db)

    #NOTE: Empty logs shouldnt trigger this
    if logs is False:
        raise HTTPException(
            status_code=500,
            detail="An internal database error has occured"
        )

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
        raise HTTPException(
            status_code=404,
            detail="The specified user does not exist"
        )

    if user is False:
        raise HTTPException(
            status_code=500,
            detail="An internal databas error has occured"
        )

    logs = await retrieve_user_logs(db=db, target_userid=str(user.id))

    #NOTE: Empty logs shouldnt trigger this
    if logs is False:
            raise HTTPException(
                status_code=500,
                detail="An internal database error has occured"
            )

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