from pydantic import BaseModel, field_validator, Field
from ipaddress import IPv4Address, IPv6Address
from exc_helper.exc_helpers import invalid_email_exc, no_valid_credentials_exc, no_valid_engine_exc, invalid_ip_address_exc,invalid_username_length_exc, invalid_url_exc, invalid_domain_exc
from email_validator import validate_email, EmailNotValidError
from enum import Enum
import validators
class IPRequest(BaseModel):
    target_ip: IPv4Address | IPv6Address
    scan_engines : list[str] = []

    @field_validator("target_ip")
    @classmethod
    def check_target_ip(cls, target_ip: IPv4Address | IPv6Address):
        if not target_ip.is_global:
            invalid_ip_address_exc()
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
                corrected_scan_engines.append(option.upper())

        if not corrected_scan_engines:
            no_valid_engine_exc()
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
                corrected_scan_engines.append(option.upper())

        if not corrected_scan_engines:
            no_valid_engine_exc()
        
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
                corrected_scan_engines.append(option.upper())

        if not corrected_scan_engines:
            no_valid_engine_exc()
        
        return corrected_scan_engines
    
class URLRequest(BaseModel):
    target_url: str
    scan_engines: list[str]

    @field_validator("target_url")
    @classmethod
    def check_target_url(cls, url: str):
        if not validators.url(url):
            invalid_url_exc()

        return url
    
    @field_validator("scan_engines")
    @classmethod
    def check_scan_engines(cls, scan_engines:list[str]):
        corrected_scan_engines = []
        aval_scan_options = ["virustotal", "alienvault"]
        for option in scan_engines:
            if option.lower() in corrected_scan_engines:
                continue
            
            if option.lower() in aval_scan_options:
                corrected_scan_engines.append(option.upper())

        if not corrected_scan_engines:
            no_valid_engine_exc()

        return corrected_scan_engines
        
class DomainRequest(BaseModel):
    target_domain: str
    scan_engines: list[str]

    @field_validator("target_domain")
    @classmethod
    def check_target(cls, target_domain: str):
        if not validators.domain(target_domain):
            invalid_domain_exc()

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
                corrected_options.append(option.upper())
        
        if not corrected_options:
            no_valid_engine_exc()
        
        return corrected_options

class UserRole(Enum):
    ADMIN = "admin"
    USER = "user"

class CreateUserRequest(BaseModel):
    username: str
    email: str
    role: UserRole
    @field_validator("username")
    @classmethod
    def check_username(cls, username: str):
        if len(username.replace(" ", "")) >16 or len(username.replace(" ", "")) < 7:
           invalid_username_length_exc()

        return username
    
    @field_validator("email")
    @classmethod
    def check_email(cls, email: str):
        try:
            validate_email(email, check_deliverability=True)
        except EmailNotValidError:
            invalid_email_exc()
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
            no_valid_credentials_exc()

        if "email" in corrected_credentials:
            try:
                validate_email(corrected_credentials["email"], check_deliverability=True)
            except EmailNotValidError:
                invalid_email_exc()

        return corrected_credentials
