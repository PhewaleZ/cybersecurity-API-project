from fastapi import HTTPException
from typing import NoReturn, Literal

def missing_resource_exc() -> NoReturn:
    raise HTTPException(
        status_code=404,
        detail="The expected resource could not been found"
    )

def internal_database_exc() -> NoReturn:
    raise HTTPException(
        status_code=500,
        detail="An internal database error has occured"
    )

def duplicate_found_exc() -> NoReturn:
    raise HTTPException(
        status_code=409,
        detail=f"Duplicate credentials, verify the email and username provided"
    )

def authorization_exc() -> NoReturn:
    raise HTTPException(
        status_code=403,
        detail="You are not authorized to perform such an action"
    )

def authentication_exc() -> NoReturn:
    raise HTTPException(
        status_code=401,
        detail="Invalid API key provided"
    )

def unnamed_file_exc() -> NoReturn:
    raise HTTPException(
        status_code=422,
        detail="The file provided has no name"
    )

def large_file_exc() -> NoReturn:
    raise HTTPException(
        status_code=413,
        detail="The size of the file provided is too large, maximum supported size is 32MB"
    )

def empty_file_exc() -> NoReturn:
    raise HTTPException(
        status_code=422,
        detail="No file was provided"
    )

def invalid_email_exc() -> NoReturn:
    raise HTTPException(
        status_code=422,
        detail="Invalid email provided"
    )

def no_valid_credentials_exc() -> NoReturn:
    raise HTTPException(
        status_code=422,
        detail="No valid credentials were provided"
    )

def password_criteria_exc() -> NoReturn:
    raise HTTPException(
                    status_code=422,
                    detail="The key provided did not meet the criteria\n" \
                    " Minimum characters: 8\n" \
                    "Minimum uppercase characters: 2\n" \
                    "Minimum quantity of numbers: 2\n" \
                    "Minimum quatity of special characters: 2"
                )

def no_valid_engine_exc() -> NoReturn:
    raise HTTPException(
                    status_code=422,
                    detail="No valid engine was specified in the request"
                )

def invalid_ip_address_exc() -> NoReturn:
    raise HTTPException(
                    status_code=422,
                    detail="The IP address provided is not a valid global IP addres"
                )

def invalid_username_length_exc() -> NoReturn:
    raise HTTPException(
                    status_code=422,
                    detail="The provided username was too long, Maximum length is 16 characters, whitespaces are filtered out"
                )

def invalid_url_exc() -> NoReturn:
    raise HTTPException(
                       status_code=422,
                       detail="The provided url is invalid"
                   )

def invalid_domain_exc() -> NoReturn:
    raise HTTPException(
                       status_code=422,
                       detail="The provided domain is invalid"
                   )

def invalid_uuid_exc() -> NoReturn:
    raise HTTPException(
                       status_code=422,
                       detail="The provided UUID is invalid"
                   )
