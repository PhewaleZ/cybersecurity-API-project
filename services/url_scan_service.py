from services.external_api.virustotal import scan_url_vt
from services.external_api.alienvault import scan_url_av
from ipaddress import IPv4Address,IPv6Address
from httpx import AsyncClient
from utilities import scan_response_template

async def scan_url_service(scan_engines: list[str], target: str, httpxclient: AsyncClient) -> list[dict]:
    results = []

    for engine in scan_engines:
        match engine:
            case "virustotal":
                virustotal_result = await scan_url_vt(target=target, httpxclient=httpxclient)
                virustotal_result = scan_response_template(result=virustotal_result, service="Virustotal", scan_type="URL")
                results.append(virustotal_result)
            case "alienvault":
                alienvault_result = await scan_url_av(target_url=target, httpxclient=httpxclient)
                alienvault_result = scan_response_template(result=alienvault_result, service="Alienvault", scan_type="URL")
                results.append(alienvault_result)

    return results