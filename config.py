from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    VIRUSTOTALAPI_KEY: str
    IPINFO_API_KEY: str
    AV_API_KEY: str
    ABUSELPDB_API_KEY: str
    POSTGRES_PASS: str
    DATABASE_NAME: str
    POSTGRES_USER: str
    POSTGRES_HOSTNAME: str
    INITIAL_USERNAME: str
    INITIAL_KEY: str
    INITIAL_EMAIL: str
    

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8"
    )

settings = Settings() # pyright: ignore[reportCallIssue]