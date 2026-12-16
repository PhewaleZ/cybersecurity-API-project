from ipaddress import IPv4Address, IPv6Address
import httpx
import asyncio
from utilities import get_config_settings, parse_json_response

async def send_request(target_ip: IPv6Address| IPv4Address, httpxclient: httpx.AsyncClient) -> tuple[bool, str|httpx.Response]:
    last_error = ""
        
    API_KEY = get_config_settings().ABUSELPDB_API_KEY

    url = 'https://api.abuseipdb.com/api/v2/check'

    querystring = {
        'ipAddress': str(target_ip),
            }

    headers = {
    'Accept': 'application/json',
    'Key': API_KEY
        }

    for i in range(4):
        try:
            response = await httpxclient.get(url=url, headers=headers, timeout=10, params=querystring)
            response.raise_for_status()

        except httpx.TimeoutException:
            return (False, "Could not communicate with the AbuseIPDB API server: request timed out.")
        
        except httpx.ConnectError:
            return (False, "Could not connect to the AbuseIPDB API server.")
        
        except httpx.HTTPStatusError as e:
            if e.response is None:
                return (False, f"The AbuseIPDB API request failed: {e}")
            match e.response.status_code:
                case 403:
                    return (False, "The AbuseIPDB API server denied the request (HTTP 403).")
                case 429:
                    return (False, "The AbuseIPDB API rate limit has been exceeded (HTTP 429).")
                case 400 | 401 | 404:
                    return (False, f"The AbuseIPDB API request failed: {e}")
                case _:
                    last_error = f"The AbuseIPDB API request failed: {e.response.status_code}: {e.response.reason_phrase}."
                    await asyncio.sleep(i**2)
                    continue
        
        except httpx.RequestError as e:
            last_error = f"The AbuseIPDB API request failed: {e}"
            await asyncio.sleep(i**2)
            continue
        else:
            return (True, response)

    return (False, last_error)
     
async def scan_ip_apdb(target_ip: IPv6Address| IPv4Address, httpxclient: httpx.AsyncClient) -> tuple[bool, str|dict]:

    response_check = await send_request(target_ip=target_ip, httpxclient=httpxclient)

    if response_check[0]:
        assert not isinstance(response_check[1], str)
        parsed = parse_json_response(response_check[1])
        if not parsed[0]:
            return (False, parsed[1])
        assert isinstance(parsed[1], dict)
        apbd_results = aggregate_apdb_results(payload=parsed[1])
        return (True, apbd_results)
    else:
        assert isinstance(response_check[1], str)
        return (False, response_check[1])
    

def aggregate_apdb_results(payload: dict) -> dict:
    json_rec_response = payload
    
    data = json_rec_response.get("data") or {}
    abpdb_score = data.get("abuseConfidenceScore")
    concern = None

    if abpdb_score:
        match abpdb_score:
            case x if 0 <= x < 20:
                concern = "level 3"
            case x if 20 <= x < 60:
                concern = "level 2"
            case x if 60 <= x:
                concern = "level 1"

    
    formatted_response = {
        "target_name": data.get("ipAddress"),
        "is_whitelist": data.get("isWhitelisted"),
        "is_tor": data.get("isTor"),
        "country_of_origin": data.get("countryCode"),
        "is_whitelisted": data.get("isWhitelisted"),
        "domain": data.get("domain"),
        "concern":{
            "abusel_score": abpdb_score,
            "concern_value":concern
        },
        "isp_details":{
            "isp_name": data.get("isp"),
            "isp_type": data.get("usageType")
        },
        "report_details":{
            "report_count": data.get("totalReports"),
            "reports": data.get("reports")
            }
    }

    return formatted_response