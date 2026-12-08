import re


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z")


def normalize_domain(domain):
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("Isi AUTHORIZED_DOMAIN dengan domain yang kamu berizin periksa.")

    domain = domain.strip().lower().rstrip(".")
    labels = domain.split(".")
    if (
        "*" in domain
        or len(labels) < 2
        or any(len(label) > 63 or not _LABEL.fullmatch(label) for label in labels)
    ):
        raise ValueError("AUTHORIZED_DOMAIN harus berupa satu domain, tanpa wildcard atau URL.")

    return domain


def is_in_scope(hostname, domain):
    hostname = hostname.strip().lower().rstrip(".")
    domain = normalize_domain(domain)
    return hostname == domain or hostname.endswith("." + domain)


def scoped_query(query, domain):
    domain = normalize_domain(domain)
    return f"{query} hostname:{domain}"
