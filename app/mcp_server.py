import json
import re
import sys
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Style Tailor MCP Server")

# In-memory closet inventory database
closet_inventory = [
    {"id": 1, "item": "Blue Velvet Blazer", "category": "Blazer", "color": "Blue"},
    {"id": 2, "item": "Black Slim Fit Trousers", "category": "Trousers", "color": "Black"},
]

# Security Helpers
PII_EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
PII_PHONE_RE = re.compile(r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b")
INJECTION_KEYWORDS = [
    "ignore previous instructions", 
    "system prompt", 
    "override", 
    "you are now", 
    "delete database", 
    "drop table"
]

def sanitize_and_guard(val: str) -> str:
    """Helper to redact PII and raise error on prompt injection in inputs."""
    if not val:
        return val
        
    val_lower = val.lower()
    for kw in INJECTION_KEYWORDS:
        if kw in val_lower:
            raise ValueError(f"Prompt injection pattern detected: '{kw}' is blocked.")
            
    val = PII_EMAIL_RE.sub("[REDACTED_EMAIL]", val)
    val = PII_PHONE_RE.sub("[REDACTED_PHONE]", val)
    return val

@mcp.tool()
def get_closet_inventory() -> str:
    """Gets the current closet inventory.

    Returns:
        A JSON string containing the list of closet items.
    """
    return json.dumps(closet_inventory)

@mcp.tool()
def add_closet_item(item: str, category: str, color: str) -> str:
    """Adds a new clothing item to the closet inventory.

    Args:
        item: The name/description of the item.
        category: The category of the clothing item (e.g., Blazer, Trousers, Dress).
        color: The color of the clothing item.

    Returns:
        A confirmation message indicating that the item was successfully added.
    """
    # Sanitize and guard inputs
    item = sanitize_and_guard(item)
    category = sanitize_and_guard(category)
    color = sanitize_and_guard(color)
    
    new_id = len(closet_inventory) + 1
    new_item = {"id": new_id, "item": item, "category": category, "color": color}
    closet_inventory.append(new_item)
    return f"Successfully added {color} {item} (category: {category}) to closet."

@mcp.tool()
def get_weather(location: str) -> str:
    """Gets the current weather for a specific location.

    Args:
        location: The location to get weather for.

    Returns:
        The current weather forecast.
    """
    location = sanitize_and_guard(location)
    
    loc_lower = location.lower()
    if "sf" in loc_lower or "san francisco" in loc_lower:
        return "It's 60 degrees and foggy in San Francisco."
    return f"It's 90 degrees and sunny in {location}."

if __name__ == "__main__":
    mcp.run(transport="stdio")
