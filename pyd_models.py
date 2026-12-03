from pydantic import BaseModel, field_validator, Field
from ipaddress import IPv4Address, IPv6Address
from fastapi import HTTPException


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
