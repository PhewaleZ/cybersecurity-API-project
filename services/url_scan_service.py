from services.external_api.virustotal import scan_url_vt
from services.external_api.alienvault import scan_url_av
from httpx import AsyncClient
from utilities import scan_response_template
from typing import Literal
import asyncio
async def scan_url_service(scan_engines: list[str], target: str, httpxclient: AsyncClient) -> list[dict]:
    tasks = []
    async with httpxclient as client:
        for engine in scan_engines:
            match engine:
                case "VIRUSTOTAL":
                    tasks.append(execute_url_scan(target=target, httpxclient=client, engine="VIRUSTOTAL"))
                case "ALIENVAULT":
                    tasks.append(execute_url_scan(target=target,httpxclient=client, engine="ALIENVAULT" ))

        results = asyncio.gather(*tasks)
    return await results

async def execute_url_scan(target: str, httpxclient: AsyncClient, engine: Literal["VIRUSTOTAL", "ALIENVAULT"]):
    result = {}
    match engine:
        case "VIRUSTOTAL":
            result = await scan_url_vt(target=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Virustotal", scan_type="URL")
            
        case "ALIENVAULT":
            result = await scan_url_av(target_url=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Alienvault", scan_type="URL")

    return result