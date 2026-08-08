from core import registry


def base_context(request):
    """Variables available to every template."""
    return {
        "categories": registry.CATEGORIES,
        "tool_count": len(registry.TOOLS),
        "app_version": "2.0.0",
    }
