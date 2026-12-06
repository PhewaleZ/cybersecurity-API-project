from services.external_api.virustotal import scan_file_hash_vt, scan_file_vt
from services.external_api.alienvault import scan_file_hash_av, scan_file_av
from httpx import AsyncClient
from utilities import scan_response_template
import asyncio
from typing import Literal
from fastapi import UploadFile, HTTPException

async def scan_file_hash_service(scan_engines: list[str], target: str, httpxclient: AsyncClient) -> list[dict]:
    tasks = []

    for engine in scan_engines:
        match engine:
            case "virustotal":
                tasks.append(execute_file_hash_scan(target=target, httpxclient=httpxclient, engine="virustotal"))
            case "alienvault":
                tasks.append(execute_file_hash_scan(target=target, httpxclient=httpxclient, engine="alienvault" ))

    results = asyncio.gather(*tasks)

    return await results

async def execute_file_hash_scan(target: str, httpxclient: AsyncClient, engine: Literal["alienvault", "virustotal"]):
    result = {}
    match engine:
        case "virustotal":
            result = await scan_file_hash_vt(file_hash=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Virustotal", scan_type="File")
            
        case "alienvault":
            result = await scan_file_hash_av(file_hash=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Alienvault", scan_type="File")

    return result

async def execute_file_scan(file: UploadFile, httpxclient: AsyncClient, engine: Literal["alienvault", "virustotal"]):
    result = {}
    match engine:
        case "virustotal":
            result = await scan_file_vt(file=file, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Virustotal", scan_type="File")
            
        case "alienvault":
            result = await scan_file_av(file=file, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Alienvault", scan_type="File")

    return result

async def scan_file_service(scan_engines: list[str], file: UploadFile, httpxclient: AsyncClient):
    tasks = []

    for engine in scan_engines:
        match engine:
            case "virustotal":
                tasks.append(execute_file_scan(file=file,httpxclient=httpxclient, engine="virustotal"))
            case "alienvault":
                tasks.append(execute_file_scan(file=file,httpxclient=httpxclient, engine="alienvault"))

    results = asyncio.gather(*tasks)

    return results

    
    