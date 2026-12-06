from pydantic import BaseModel, field_validator, Field
from ipaddress import IPv4Address, IPv6Address
from fastapi import HTTPException
from email_validator import validate_email, EmailNotValidError
from enum import Enum
from password_strength import PasswordPolicy

class IPRequest(BaseModel):
    target_ip: IPv4Address | IPv6Address
    scan_engines : list[str] = []

    @field_validator("target_ip")
    @classmethod
    def check_target_ip(cls, target_ip: IPv4Address | IPv6Address):
        if not target_ip:
            raise HTTPException(
                status_code=422,
                detail="The 'target_ip' field is empty"
            )

        if not target_ip.is_global:
            raise HTTPException(
                status_code=422,
                detail="The IP address provided is not a valid global IP addres"
            )
        else:
            return target_ip
    
    @field_validator("scan_engines")
    @classmethod
    def check_scan_engines(cls, scan_engines:list[str]):
        corrected_scan_engines = []
        aval_scan_options = ["alienvault", "virustotal", "abuselpdb"]
        for option in scan_engines:
            #NOTE: This prevents the same scan engine being used over and over just because the user input it more than twice
            if option.lower() in corrected_scan_engines:
                continue

            if option.lower() in aval_scan_options:
                corrected_scan_engines.append(option.lower())

        if not corrected_scan_engines:
            raise HTTPException(
                    status_code=422,
                    detail="No valid engine was specified in the request"
                        )
        else:
            return corrected_scan_engines

class FileHashRequest(BaseModel):
    target_hash: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    scan_engines: list[str]

    @field_validator("scan_engines")
    @classmethod
    def check_scan_engines(cls, scan_engines:list[str]):
        corrected_scan_engines = []
        aval_scan_options = ["virustotal", "alienvault"]
        for option in scan_engines:
            if option.lower() in corrected_scan_engines:
                continue
            
            if option.lower() in aval_scan_options:
                corrected_scan_engines.append(option.lower())

        if not corrected_scan_engines:
            raise HTTPException(
                status_code=422,
                detail="No valid engine was specified in the request"
            )
        
        return corrected_scan_engines

class FileRequest(BaseModel):
    file_password: str | None
    scan_engines: list[str]

    @field_validator("scan_engines")
    @classmethod
    def check_scan_engines(cls, scan_engines:list[str]):
        corrected_scan_engines = []
        aval_scan_options = ["virustotal", "alienvault"]
        for option in scan_engines:
            if option.lower() in corrected_scan_engines:
                continue
            
            if option.lower() in aval_scan_options:
                corrected_scan_engines.append(option.lower())

        if not corrected_scan_engines:
            raise HTTPException(
                status_code=422,
                detail="No valid engine was specified in the request"
            )
        
        return corrected_scan_engines
    
class URLRequest(BaseModel):
    target_url: str
    scan_engines: list[str]
    @field_validator("target_url")
    def check_target_url(cls, target_url:str):
        if not target_url:
            raise HTTPException(
                status_code=422,
                detail="The 'target_url' field is empty"
            )
        else:
            return target_url
        
    @field_validator("scan_engines")
    @classmethod
    def check_scan_engines(cls, scan_engines:list[str]):
        corrected_scan_engines = []
        aval_scan_options = ["virustotal", "alienvault"]
        for option in scan_engines:
            if option.lower() in corrected_scan_engines:
                continue
            
            if option.lower() in aval_scan_options:
                corrected_scan_engines.append(option.lower())

        if not corrected_scan_engines:
            raise HTTPException(
                status_code=422,
                detail="No valid engine was specified in the request"
            )

        return corrected_scan_engines
        
class DomainRequest(BaseModel):
    target_domain: str
    scan_engines: list[str]
    @field_validator("target_domain")
    @classmethod
    def check_target_domain(cls, target_domain:str):
        if not target_domain:
            raise HTTPException(
                status_code=422,
                detail="The 'target_domain' field is empty"
            )
        else:
            return target_domain

    @field_validator("scan_engines")
    @classmethod
    def check_scan_engines(cls, scan_engines: list[str]):
        aval_scan_options = ["alienvault", "virustotal"]
        corrected_options = []
        for option in scan_engines:
            if option.lower() in corrected_options:
                continue
            
            if option.lower() in aval_scan_options:
                corrected_options.append(option.lower())
        
        if not corrected_options:
            raise HTTPException(
                        status_code=422,
                        detail="No valid engine was specified in the request"
                    )
        
        return corrected_options

class UserRole(Enum):
    ADMIN = "admin"
    USER = "user"

password_policy= PasswordPolicy.from_names(
    length=8,
    uppercase=2,
    numbers=2,
    special=2,
)

class CreateUseRequest(BaseModel):
    username: str
    key: str
    email: str
    role: UserRole
    @field_validator("username")
    @classmethod
    def check_username(cls, username: str):
        if len(username.replace(" ", "")) >16:
            raise HTTPException(
                status_code=422,
                detail="The provided username was too long, Maximum length is 16 characters, whitespaces are filtered out"
            )

    @field_validator("key")
    @classmethod
    def check_key(cls, key:str):
        test= password_policy.test(key)

        if not test:
            return key
        else:
            raise HTTPException(
                status_code=422,
                detail="The key provided did not meet the criteria\n" \
                " Minimum characters: 8\n" \
                "Minimum uppercase characters: 2\n" \
                "Minimum quantity of numbers: 2\n" \
                "Minimum quatity of special characters: 2"
            )
    
    @field_validator("email")
    @classmethod
    def check_email(cls, email: str):
        try:
            validate_email(email, check_deliverability=True)
        except EmailNotValidError:
            raise HTTPException(
                status_code=422,
                detail="Invalid Email"
            )
        else:
            return email

class UpdateUserRequest(BaseModel):
    target_user_id: str
    credentials: dict[str, str]
    #NOTE: There are 3 possible keys, each representing the field the user wants to update

    @field_validator("credentials")
    @classmethod
    def check_credentials(cls, credentials: dict[str, str]):
        valid_keys = {"key", "username", "email"}
        corrected_credentials = {
            name: value for name, value in credentials.items() if name in valid_keys
        }

        if not corrected_credentials:
            raise HTTPException(
                status_code=422,
                detail="No valid credential to be updated was provided"
            )

        if "email" in corrected_credentials:
            try:
                validate_email(corrected_credentials["email"], check_deliverability=True)
            except EmailNotValidError:
                raise HTTPException(
                    status_code=422,
                    detail="Invalid Email"
                )

        return corrected_credentials
        