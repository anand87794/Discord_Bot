"""
OffSecMentor - Global Configuration
Centralized settings for AI models and shared constants.
"""

# AI Model Priority List (Rotation Sequence)
# Only confirmed working models are included here.
GEMINI_MODELS = [
    "gemini-3-flash-preview",
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
    "gemini-1.5-flash",
    "gemini-1.5-pro",
]

# Discord Configuration Defaults
DEFAULT_EMBED_COLOR = 0xFF6600  # Orange
SUCCESS_COLOR = 0x00FF00        # Green
ERROR_COLOR = 0xFF0000          # Red
INFO_COLOR = 0x00FFEE           # Cyan
DEEPDIVE_COLOR = 0x9900FF        # Purple
CTF_COLOR = 0x9B59B6            # Amethyst

# Knowledge Base Paths
BOOKS_DIR = "books"
SYSTEM_PROMPT_PATH = "system_prompt.txt"
