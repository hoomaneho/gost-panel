"""Printable account labels, independent of shell syntax and URL encoding."""
def valid_account_name(value,maximum=32):
    return (isinstance(value,str) and 1<=len(value)<=maximum
            and all((c.isprintable() or c=='\u200c') and not c.isspace() and c not in "/\\'," for c in value))
