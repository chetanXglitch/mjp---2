from django import template

register = template.Library()

@register.filter
def split(value, arg):
    """Split a string by the given argument."""
    return value.split(arg)

@register.filter
def get_item(value, key):
    """
    Get an item from a list by index or from a dictionary by key.

    Usage:
        {{ my_list|get_item:0 }}
        {{ my_dict|get_item:'key' }}
    """
    try:
        # Try to use as a list index
        return value[int(key)]
    except (IndexError, ValueError, TypeError):
        try:
            # Try to use as a dictionary key
            return value.get(key, value.get(str(key), ''))
        except (AttributeError, TypeError):
            return ''

@register.filter
def trim(value):
    """Trim whitespace from a string."""
    if value:
        return value.strip()
    return ''


@register.filter
def cvss_badge_class(score):
    """Return Bootstrap badge classes for a numeric CVSS score."""
    from scanner.cvss_service import get_cvss_badge_class
    return get_cvss_badge_class(score)


@register.filter
def cvss_rating_label(score):
    """Return human-readable CVSS severity label for a numeric CVSS score."""
    from scanner.cvss_service import score_to_severity
    rating = score_to_severity(score)
    return rating.title() if rating != 'unknown' else 'Unscored'


@register.filter
def cvss_source_label(source):
    """Return human-readable label for a CVSS source code."""
    from scanner.cvss_service import get_cvss_source_label
    return get_cvss_source_label(source)


@register.filter
def cvss_score_display(score):
    """Format a CVSS score to 1 decimal place or an em-dash if missing/zero."""
    from scanner.cvss_service import parse_cvss_score
    parsed = parse_cvss_score(score)
    if parsed is None or parsed <= 0.0:
        return '—'
    return f'{parsed:.1f}'


@register.filter
def percentage(value, total):
    """Calculate integer percentage safely for progress bars."""
    try:
        v = float(value or 0)
        t = float(total or 0)
        if t <= 0 or v <= 0:
            return 0
        return max(1, min(100, round((v / t) * 100)))
    except (TypeError, ValueError, ZeroDivisionError):
        return 0
