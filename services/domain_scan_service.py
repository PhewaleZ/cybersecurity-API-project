from services.external_api.virustotal import scan_ip_domain_vt
from services.external_api.alienvault import scan_domain_av
from httpx import AsyncClient
from utilities import scan_response_template

async def scan_domain_service(scan_engines: list[str], target: str, httpxclient: AsyncClient) -> list[dict]:
    results = []

    for engine in scan_engines:
        match engine:
            case "virustotal":
                virustotal_result = await scan_ip_domain_vt(target=target, scan_type="DOMAIN", httpxclient=httpxclient)
                virustotal_result = scan_response_template(result=virustotal_result, service="Virustotal", scan_type="Domain")
                results.append(virustotal_result)
            case "alienvault":
                alienvault_result = await scan_domain_av(target_domain=target, httpxclient=httpxclient)
                alienvault_result = scan_response_template(result=alienvault_result, service="Alienvault", scan_type="Domain")
                results.append(alienvault_result)

    return results