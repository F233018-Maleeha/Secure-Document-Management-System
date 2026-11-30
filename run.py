"""Start SecureDocs:  python run.py   (then open http://127.0.0.1:8000)"""
import uvicorn

from app.config import Settings

if __name__ == "__main__":
    s = Settings.from_env()
    uvicorn.run("app.main:create_app", factory=True, host=s.host, port=s.port,
                proxy_headers=False, server_header=False, log_level="info")
