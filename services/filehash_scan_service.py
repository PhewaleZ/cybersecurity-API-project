from services.external_api.virustotal import scan_file_hash_vt
from services.external_api.alienvault import scan_file_hash_av
from httpx import AsyncClient
from utilities import scan_response_template

async def scan_file_hash_service(scan_engines: list[str], target: str, httpxclient: AsyncClient) -> list[dict]:
    results = []

    for engine in scan_engines:
        match engine:
            case "virustotal":
                virustotal_result = await scan_file_hash_vt(file_hash=target, httpxclient=httpxclient)
                virustotal_result = scan_response_template(result=virustotal_result, service="Virustotal", scan_type="File")
                results.append(virustotal_result)
            case "alienvault":
                alienvault_result = await scan_file_hash_av(file_hash=target, httpxclient=httpxclient)
                alienvault_result = scan_response_template(result=alienvault_result, service="Alienvault", scan_type="File")
                results.append(alienvault_result)

    return results