from typing import Any, Literal, TypedDict

from sqlalchemy.ext.asyncio import AsyncSession

from database.db_schema import Log
from database.db_functions import record_log, retrieve_all_logs, retrieve_user_logs


AdminLogDetail = Literal[
    "new_user",
    "password_change",
    "up_priv",
    "down_priv",
    "deleted_user",
    "user_update",
]
LogDetail = Literal[
    "new_user",
    "password_change",
    "up_priv",
    "down_priv",
    "deleted_user",
    "user_update",
    "standard_scan",
]


class AdminLogDetails(TypedDict):
    Effect: str
    Done_by: str


class ScanLogDetails(TypedDict):
    Effect: str
    Done_by: str
    Scan_data: dict[str, Any]


class LogPayload(TypedDict):
    Data: AdminLogDetails | ScanLogDetails

#NOTE: data represents the affected user, for example the created user
def admin_log(data: str, detail: AdminLogDetail, subject_name: str) -> LogPayload:
    match detail:
        #For the case where a new user is created a name has to be returned
        case "new_user":
            effect = f"New account created with name: {data}"
        case "password_change":
            effect = f"The following user had their password changed: {data}"
        case "up_priv":
            effect = f"A user has been granted administrative privileges: {data}"
        case "down_priv":
            effect = f"A user has lost administrative privileges: {data}"
        case "deleted_user":
            effect = f"A user has been deleted: {data}"
        case "user_update":
            effect = f"The following credentials were updated: {data}"

    return {"Data": {"Effect": effect, "Done_by": subject_name}}


def scan_log(subject_name: str, scan_result: dict[str, Any]) -> LogPayload:
    return {
        "Data": {
            "Effect": "A scan has been done",
            "Done_by": subject_name,
            "Scan_data": scan_result,
        }
    }

async def create_log(
    log_type: Literal["administrative", "scan_result"],
    log_detail: LogDetail,
    subject_name: str,
    subject_id: str,
    db: AsyncSession,
    scan_result: dict[str, Any] | None = None,
    admin_data: str = "",
) -> bool:
    if log_type == "administrative":
        if log_detail == "standard_scan":
            raise ValueError("Administrative logs require an administrative log_detail")
        log = admin_log(data=admin_data, subject_name=subject_name, detail=log_detail)
    else:
        if log_detail != "standard_scan":
            raise ValueError("Scan logs require log_detail='standard_scan'")
        if scan_result is None:
            raise ValueError("scan_result is required for scan logs")
        log = scan_log(subject_name=subject_name, scan_result=scan_result)

    log_obj = Log(user_id=subject_id, data=log)
    return await record_log(db=db, log_obj=log_obj)


async def export_logs(
    db: AsyncSession,
    retrieve_all: bool,
    target_userid: str = "",
) -> list[dict[str, Any]]:
    if retrieve_all:
        all_logs = await retrieve_all_logs(db=db)
    else:
        all_logs = await retrieve_user_logs(db=db, target_userid=target_userid)

    if all_logs is None:
        raise RuntimeError("Unable to retrieve logs")

    return [
        {
            "log_detail": row["data"],
            "created_at": row["timestamp"].isoformat(),
            "log_subjectid": str(row["user_id"]),
            "log_id": str(row["log_id"]),
        }
        for row in all_logs
    ]
    