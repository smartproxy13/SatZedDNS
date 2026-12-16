"""Helper prefix IP: parsing + pengecekan containment whitelist.

Aturan: whitelist 10.0.0.0/24 harus melindungi 10.0.0.5/32 (dan sebaliknya
sebuah prefix yang berada di dalam entri whitelist). Metode lama (exact string
match) tidak melindungi IP di dalam subnet.
"""
import ipaddress


def parse_net(value):
    """'10.0.0.5' -> IPv4Network('10.0.0.5/32'); None kalau tidak valid."""
    if not value:
        return None
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except (ValueError, TypeError):
        return None


def normalize(value):
    """Return string network ternormalisasi, atau None kalau tidak valid."""
    net = parse_net(value)
    return str(net) if net is not None else None


def build_whitelist(values):
    """Bangun daftar network whitelist dari iterable string prefix."""
    nets = []
    for v in values or ():
        net = parse_net(v)
        if net is not None:
            nets.append(net)
    return nets


def is_whitelisted(net, whitelist_nets):
    """True kalau `net` sama dengan atau berada di dalam salah satu whitelist.

    net & whitelist_nets harus ipaddress network object dengan versi sama;
    versi berbeda otomatis tidak match (subnet_of akan raise TypeError).
    """
    if net is None:
        return False
    for w in whitelist_nets:
        if w.version != net.version:
            continue
        if net == w:
            return True
        try:
            if net.subnet_of(w):
                return True
        except (TypeError, ValueError):
            continue
    return False


def whitelist_strings_matching(values, whitelist_nets):
    """Filter iterable string prefix, kembalikan yang terlindungi whitelist."""
    protected = []
    for v in values:
        net = parse_net(v)
        if is_whitelisted(net, whitelist_nets):
            protected.append(str(net) if net is not None else v)
    return protected


def aggregate_prefixes(values):
    """Kembalikan set prefix minimal: buang prefix yang sudah tercakup prefix lain.

    Untuk whitelist-by-ASN: ASN besar mengumumkan banyak more-specific
    (Google AS15169 = 1440 prefix). Agregasi menyisakan set covering minimal
    (~82 prefix) = prefix utama yang stabil / sering diumumkan. Coverage tetap
    identik (tidak ada IP yang hilang, tidak ada over-cover).
    """
    nets = []
    for v in values or ():
        net = parse_net(v)
        if net is not None:
            nets.append(net)
    nets.sort(key=lambda n: (n.prefixlen, n.network_address.packed))
    keep = []
    for n in nets:
        covered = False
        for k in keep:
            if k.version != n.version:
                continue
            if n.subnet_of(k):  # n == k juga True -> buang duplikat
                covered = True
                break
        if not covered:
            keep.append(n)
    return [str(n) for n in keep]


def passes_prefix_filter(net_obj, min_prefixlen):
    """True kalau prefix lolos filter ukuran subnet.

    min_prefixlen None / '' / non-angka -> host-only:
        prefixlen HARUS == max_prefixlen (IPv4 /32, IPv6 /128).
    min_prefixlen = N (int)            -> prefixlen >= N (lebih spesifik atau sama).
        Misal N=24 pada feed IPv4: izinkan /24 sampai /32.
    """
    if net_obj is None:
        return False
    if min_prefixlen is None or min_prefixlen == '':
        return net_obj.prefixlen == net_obj.max_prefixlen
    try:
        return net_obj.prefixlen >= int(min_prefixlen)
    except (TypeError, ValueError):
        return net_obj.prefixlen == net_obj.max_prefixlen
