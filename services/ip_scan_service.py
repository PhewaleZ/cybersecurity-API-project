from services.external_api.ipinfoAPI import Ipinfoscan
from services.external_api.virustotal import scan_ip_domain_vt
from services.external_api.abuselpdb import scan_ip_apdb
from services.external_api.alienvault import scan_ip_av
from ipaddress import IPv4Address,IPv6Address
from httpx import AsyncClient
from utilities import scan_response_template

async def scan_ip_service(scan_engines: list[str], target: IPv6Address|IPv4Address, httpxclient: AsyncClient) -> list[dict]:
    results = []

    ipinfo_result = await Ipinfoscan(target_ip=target, httpxclient=httpxclient)
    ipinfo_result = scan_response_template(result=ipinfo_result, service="Ipinfo", scan_type="IPaddress")

    results.append(ipinfo_result)

    for engine in scan_engines:
        match engine:
            case "virustotal":
                virustotal_result = await scan_ip_domain_vt(target=target, scan_type="IP", httpxclient=httpxclient)
                virustotal_result = scan_response_template(result=virustotal_result, service="Virustotal", scan_type="IPaddress")
                results.append(virustotal_result)
            case "abuselpdb":
                apuselpbd_result = await scan_ip_apdb(target_ip=target, httpxclient=httpxclient)
                apuselpbd_result = scan_response_template(result=apuselpbd_result, service="AbuselPDB", scan_type="IPaddress")
                results.append(apuselpbd_result)
            case "alienvault":
                alienvault_result = await scan_ip_av(target_ip=target, httpxclient=httpxclient)
                alienvault_result = scan_response_template(result=alienvault_result, service="Alienvault", scan_type="IPaddress")
                results.append(alienvault_result)

    return results