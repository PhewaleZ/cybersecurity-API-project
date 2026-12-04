from services.external_api.virustotal import scan_ip_domain_vt
from services.external_api.alienvault import scan_domain_av
from httpx import AsyncClient
from utilities import scan_response_template
import asyncio
from typing import Literal
async def scan_domain_service(scan_engines: list[str], target: str, httpxclient: AsyncClient) -> list[dict]:
    tasks = []

    async with httpxclient as client:
        for engine in scan_engines:
            match engine:
                case "virustotal":
                    tasks.append(execute_domain_scan(target=target, httpxclient=client, engine="virustotal"))       
                case "alienvault":
                    tasks.append(execute_domain_scan(target=target, httpxclient=client, engine="alienvault"))

    results = asyncio.gather(*tasks)

    return await results

async def execute_domain_scan(target: str, httpxclient: AsyncClient, engine: Literal["virustotal", "alienvault"]):
    result = {}
    match engine:
        case "virustotal":
            result = await scan_ip_domain_vt(target=target, scan_type="DOMAIN", httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Virustotal", scan_type="Domain")
            
        case "alienvault":
            result = await scan_domain_av(target_domain=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Alienvault", scan_type="Domain")

    return result