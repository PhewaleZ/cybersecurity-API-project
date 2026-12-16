from typing import Literal
from  ipaddress import IPv4Address, IPv6Address
import httpx
from fastapi import UploadFile
import asyncio
from utilities import get_config_settings, parse_json_response

async def send_request(query_type: Literal["IPV4", "IPV6", "DOMAIN", "HASH", "URL", "FILE"], httpxclient: httpx.AsyncClient, is_post: bool = False, files: dict = {} ,target_detail: str|IPv6Address|IPv4Address = "") -> tuple[bool, str|httpx.Response]:
    url = ''
    last_error = ''

    API_KEY = get_config_settings().AV_API_KEY
    
    header = {"X-OTX-API-KEY": API_KEY}

    match query_type:
        case "IPV4":
            url=f"https://otx.alienvault.com/api/v1/indicators/IPv4/{target_detail}/general"
        case "IPV6":
            url=f"https://otx.alienvault.com//api/v1/indicators/IPv6/{target_detail}/general"
        case "DOMAIN":
            url=f"https://otx.alienvault.com/api/v1/indicators/domain/{target_detail}/general"
        case "HASH":
            url=f"https://otx.alienvault.com/api/v1/indicators/file/{target_detail}/general"
        case "URL":
            url=f"https://otx.alienvault.com/api/v1/indicators/url/{target_detail}/general"
        case "FILE":
            url=f"https://otx.alienvault.com/api/v1/indicators/submit_file"
    
    for i in range(4):
        try:
            if is_post:
                response = await httpxclient.post(url=url, headers=header, files=files, timeout=10)
            else:
                response = await httpxclient.get(url=url, headers=header, timeout=10)

            response.raise_for_status()

        except httpx.TimeoutException:
            return (False, "Could not communicate with the AlienVault API server: request timed out.")
        
        except httpx.ConnectError:
            return (False, "Could not connect to the AlienVault API server.")
    
        except httpx.HTTPStatusError as e:
            if e.response is None:
                return (False, f"The AlienVault API request failed: {e}")
            match e.response.status_code:
                case 403:
                    return (False, "The AlienVault API server denied the request (HTTP 403).")
                case 429:
                    return (False, "The AlienVault API rate limit has been exceeded (HTTP 429).")
                case 400 | 401 | 404:
                    return (False, f"The AlienVault API request failed: {e}")
                case _:
                    last_error = f"The AlienVault API request failed with HTTP {e.response.status_code}: {e.response.reason_phrase}."
                    await asyncio.sleep(i**2)
                    continue
    
        except httpx.RequestError as e:
            last_error = f"The AlienVault API request failed: {e}"
            await asyncio.sleep(i**2)
            continue

        else:
            return(True, response)
        
    return (False, last_error)


async def scan_file_hash_av(file_hash: str, httpxclient: httpx.AsyncClient) -> tuple[bool, str| dict]:

    response_check = await send_request(query_type="HASH", target_detail=file_hash, httpxclient=httpxclient)

    if response_check[0]:
        assert isinstance(response_check[1], httpx.Response)
        parsed = parse_json_response(response_check[1])
        if not parsed[0]:
            return (False, parsed[1])
        assert isinstance(parsed[1], dict)
        av_result = aggregate_av_results(parsed[1])
        return (True, av_result)
    else:
        assert isinstance(response_check[1], str)
        return (False, response_check[1])

#NOTE: This function may cause future problems as i am not certain if it the av api will accept the parameters in the http request
async def scan_file_av(file: UploadFile, httpxclient: httpx.AsyncClient) -> tuple[bool, str|dict]:
    files = {"file": (file.filename, file.file, file.content_type)}

    response_check = await send_request(files=files, query_type="FILE", httpxclient=httpxclient)

    if not response_check[0]:
        assert isinstance(response_check[1], str)
        return (False, response_check[1])
    
    assert isinstance(response_check[1], httpx.Response)
    parsed = parse_json_response(response_check[1])

    if not parsed[0]:
        return (False, parsed[1])

    result = parsed[1]
    assert isinstance(result, dict)

    if result.get("status", {}) == "ok":
        link = {"result_link" : "https://otx.alienvault.com/submissions/list"}
        return (True, link)
    else:
        return (False, "Could not submit the file to AlienVault's API.")
    
async def scan_ip_av(target_ip: IPv4Address| IPv6Address, httpxclient: httpx.AsyncClient) -> tuple[bool, str| dict]:

    if isinstance(target_ip, IPv4Address):
        response_check = await send_request(query_type="IPV4", target_detail=target_ip, httpxclient=httpxclient)
    else:
        response_check = await send_request(query_type="IPV6", target_detail=target_ip, httpxclient=httpxclient)

    if response_check[0]:
        assert isinstance(response_check[1], httpx.Response)
        parsed = parse_json_response(response_check[1])
        if not parsed[0]:
            return (False, parsed[1])
        assert isinstance(parsed[1], dict)
        av_result = aggregate_av_results(parsed[1])
        return (True, av_result)
    else:
        assert isinstance(response_check[1], str)
        return (False, response_check[1])

async def scan_domain_av(target_domain: str, httpxclient: httpx.AsyncClient) -> tuple[bool, str|dict]:
    response_check = await send_request(query_type="DOMAIN", target_detail=target_domain, httpxclient=httpxclient)

    if response_check[0]:
        assert isinstance(response_check[1], httpx.Response)
        parsed = parse_json_response(response_check[1])
        if not parsed[0]:
            return (False, parsed[1])
        assert isinstance(parsed[1], dict)
        av_result = aggregate_av_results(parsed[1])
        return (True, av_result)
    else:
        assert isinstance(response_check[1], str)
        return (False, response_check[1])
    
async def scan_url_av(target_url: str, httpxclient: httpx.AsyncClient) -> tuple[bool, str|dict]:
    response_check = await send_request(query_type="URL", target_detail=target_url, httpxclient=httpxclient)
    if not response_check[0]:
        assert isinstance(response_check[1], str)
        return (False, response_check[1])
    else:
        assert isinstance(response_check[1], httpx.Response)
        parsed = parse_json_response(response_check[1])
        if not parsed[0]:
            return (False, parsed[1])
        result_json = parsed[1]
        assert isinstance(result_json, dict)
    if result_json.get("detail", {}) == "endpoint not found":
        return (False, "The AlienVault API could not find the requested URL endpoint.")
    else:
        av_result = aggregate_av_results(result_json)
        return (True, av_result)
    
def aggregate_av_results(json_rec_response: dict) -> dict:
    details_of_pulses = []
    pulse_info = json_rec_response.get("pulse_info") or {}
    pulses = pulse_info.get("pulses") or []
    pulse_count = pulse_info.get("count")
    if not pulse_count:
        pulse_count = len(pulses)

    #NOTE: The key "base_indicator" is used to hint if AV actually had the target in its database
    try:
        found = bool(json_rec_response.get("base_indicator"))
    except ValueError:
        found = "Uncertain"

    for pulse in pulses:
        pulse_id = pulse.get("id")
        pulse_name = pulse.get("name")

        details_of_pulses.append({"name":pulse_name,
                                  "id": pulse_id})
        
    #NOTE: If less than 3 pulses are found then its treated as level 3, as the absence of evidence doesn't mean that the target is clean
    concern_lvl = ""
    match pulse_count:
        case count if count <= 2:
            concern_lvl = "level 3"
        case count if 3 <= count <= 5:
            concern_lvl = "level 2"
        case count if count >= 6:
            concern_lvl = "level 1"

    target_name = json_rec_response.get("indicator")
    formatted_response ={
        "target":target_name,
        "pulse_count":pulse_count,
        "found":found,
        "pulse_details":{
            "pulses":details_of_pulses,
            "concern": concern_lvl
        }
    }

    return formatted_response