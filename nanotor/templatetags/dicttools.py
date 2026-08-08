from django import template

register = template.Library()


@register.filter
def get_item(mapping, key):
    """Dictionary lookup with a dynamic key."""
    try:
        return mapping[key]
    except (KeyError, TypeError):
        return None
