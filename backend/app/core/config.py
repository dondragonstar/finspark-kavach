import os
from dotenv import load_dotenv

load_dotenv()

GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./kavach.db")
WS_BROADCAST_INTERVAL = float(os.getenv("WS_BROADCAST_INTERVAL", "2.0"))
