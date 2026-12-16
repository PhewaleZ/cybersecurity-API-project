from ipaddress import IPv4Address, IPv6Address
import httpx
import asyncio
from utilities import get_config_settings, parse_json_response

async def send_request(httpxclient: httpx.AsyncClient, target_ip: IPv4Address | IPv6Address) -> tuple[bool, str | httpx.Response]:
    API_KEY = get_config_settings().IPINFO_API_KEY
    last_error = ''
    
    url = f"https://api.ipinfo.io/lite/{target_ip}?token={API_KEY}"

    for i in range(4):
        try:
            response = await httpxclient.get(url=url, timeout=8)
            response.raise_for_status()

        except httpx.TimeoutException:
            last_error = "Could not communicate with the IPinfo API server: request timed out."
            continue

        except httpx.ConnectError:
            last_error = "Could not connect to the IPinfo API server."
            continue

        except httpx.HTTPStatusError as e:
            match e.response.status_code:
                case 403:
                    return (False, "The IPinfo API server denied the request (HTTP 403).")

                case 429:
                    return (False, "The IPinfo API rate limit has been exceeded (HTTP 429).")

                case 400 | 401 | 404:
                    return (False, f"The IPinfo API request failed: {e}")

                case _:
                    last_error = f"The IPinfo API request failed with HTTP {e.response.status_code}:{e.response.reason_phrase}."
                    await asyncio.sleep(i**2)
                    continue

        except httpx.RequestError as e:
            await asyncio.sleep(i**2)
            last_error = f"The IPinfo API request failed: {e}"
            continue

        else:
            return (True, response)

    return (False, last_error)

    
def aggregate_results(payload: dict) -> dict:
    json_rec_response = payload
    
    ipinfo_results={
        "IP Address": json_rec_response.get("ip"),
        "asn_code": json_rec_response.get("asn"),
        "as_name": json_rec_response.get("as_name"),
        "as_domain": json_rec_response.get("as_domain"),
        "country": json_rec_response.get("country"),
    }
    return ipinfo_results

async def Ipinfoscan(target_ip: IPv4Address| IPv6Address, httpxclient: httpx.AsyncClient) -> tuple[bool, str| dict ]:
    
    response_check = await send_request(target_ip=target_ip, httpxclient=httpxclient)

    if response_check[0]:
        assert not isinstance(response_check[1], str)
        parsed = parse_json_response(response_check[1])
        if not parsed[0]:
            return (False, parsed[1])
        assert isinstance(parsed[1], dict)
        ipinfo_results = aggregate_results(payload=parsed[1])
        return (True, ipinfo_results)
    else:
        assert isinstance(response_check[1], str)
        return (False, response_check[1])