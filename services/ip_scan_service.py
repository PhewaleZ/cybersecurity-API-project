from services.external_api.ipinfoAPI import Ipinfoscan
from services.external_api.virustotal import scan_ip_domain_vt
from services.external_api.abuselpdb import scan_ip_apdb
from services.external_api.alienvault import scan_ip_av
from ipaddress import IPv4Address,IPv6Address
from httpx import AsyncClient
import asyncio
from utilities import scan_response_template
from typing import Literal

async def scan_ip_service(scan_engines: list[str], target: IPv6Address|IPv4Address, httpxclient: AsyncClient) -> list[dict]:
    tasks = []
    async with httpxclient as client:
        tasks.append(execute_ip_scan(target=target, httpxclient=client, engine="IPINFO"))
        for engine in scan_engines:
            match engine:
                case "VIRUSTOTAL":
                    tasks.append(execute_ip_scan(target=target, httpxclient=client, engine="VIRUSTOTAL"))
                case "ABUSELPDB":
                    tasks.append(execute_ip_scan(target=target, httpxclient=client, engine="ABUSELPDB"))
                case "ALIENVAULT":
                    tasks.append(execute_ip_scan(target=target, httpxclient=client, engine="ALIENVAULT"))

        results = asyncio.gather(*tasks)

    return await results

async def execute_ip_scan(target: IPv6Address|IPv4Address, httpxclient: AsyncClient, engine: Literal["VIRUSTOTAL", "ABUSELPDB", "ALIENVAULT", "IPINFO"]):
    result = {}
    match engine:
        case "VIRUSTOTAL":
            result = await scan_ip_domain_vt(target=target, scan_type="IP", httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Virustotal", scan_type="IPaddress")
            
        case "ABUSELPDB":
            result = await scan_ip_apdb(target_ip=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="AbuselPDB", scan_type="IPaddress")
            
        case "ALIENVAULT":
            result = await scan_ip_av(target_ip=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Alienvault", scan_type="IPaddress")

        case "IPINFO":
            result = await Ipinfoscan(target_ip=target, httpxclient=httpxclient)
            result = scan_response_template(result=result, service="Ipinfo", scan_type="IPaddress")

    return result