"""Shared JSON object hook for configuration and administrative decisions."""


def unique_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("duplicate configuration property")
        fields[key] = value
    return fields
