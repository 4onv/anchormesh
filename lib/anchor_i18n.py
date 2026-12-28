"""Message catalogs of anchor-core (service texts: validation errors, CLI output, comments in rendered files).

Layout of a catalog root (the core, every plugin and the site settings directory are roots):

    <root>/locale/<lang>/<domain>.json      {"key": "text with {placeholders}", ...}
    <root>/locale/<lang>/templates/<name>   localized variant of templates/<name>

English (`en`) is the default and the fallback: every key must exist in the core/plugin `en` catalogs. Roots are
loaded in order core -> plugins -> site, a later root overrides a key of an earlier one. The site settings directory
is where deployment-specific wording lives (it may override any key or template of the core and plugins).
Domains: `core` (render/validation), `cli` (provision-anchor), `node` (scripts on the node: rendered into
messages.json / messages.sh of the bundle).
"""
import json
import os

DEFAULT_LANG = "en"
_state = {"lang": DEFAULT_LANG, "roots": [], "en": {}, "cur": {}, "by_domain": {}}


def _read_dir(root, lang):
    d = os.path.join(root, "locale", lang)
    out = {}
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        if f.endswith(".json"):
            with open(os.path.join(d, f), encoding="utf-8") as fh:
                out[f[:-5]] = {k: v for k, v in json.load(fh).items() if not k.startswith("_")}
    return out


def setup(roots, lang=None):
    """Load catalogs of `roots` (core first, site last) for `lang` (None -> en)."""
    lang = lang or DEFAULT_LANG
    en, cur, dom = {}, {}, {}
    for r in roots:
        for domain, kv in _read_dir(r, DEFAULT_LANG).items():
            en.update(kv)
            dom.setdefault(domain, {}).update({k: None for k in kv})
        if lang != DEFAULT_LANG:
            for domain, kv in _read_dir(r, lang).items():
                cur.update(kv)
                dom.setdefault(domain, {}).update({k: None for k in kv})
        else:
            # site overrides of English wording live in locale/en as well
            pass
    _state.update(lang=lang, roots=list(roots), en=en, cur=cur, by_domain=dom)


def lang():
    return _state["lang"]


def T(key, /, **kw):
    """Text of `key` in the active language (fallback: English, then the key itself)."""
    s = _state["cur"].get(key)
    if s is None:
        s = _state["en"].get(key, key)
    return s.format(**kw) if kw else s


def domain(name):
    """All keys of a domain with texts in the active language (for catalogs rendered to the node)."""
    return {k: T(k) for k in sorted(_state["by_domain"].get(name, {}))}


def template_path(name, default_dir):
    """Localized template: the last root having locale/<lang>/templates/<name>, else <default_dir>/<name>."""
    if _state["lang"] != DEFAULT_LANG:
        for r in reversed(_state["roots"]):
            p = os.path.join(r, "locale", _state["lang"], "templates", name)
            if os.path.isfile(p):
                return p
    for r in reversed(_state["roots"]):
        p = os.path.join(r, "locale", DEFAULT_LANG, "templates", name)
        if os.path.isfile(p):
            return p
    return os.path.join(default_dir, name)


def shell_catalog(kv):
    """messages.sh for bash scripts on the node: MSG_<key with . and - as _>='text' (single-quoted)."""
    out = ["# anchor-core: node messages (" + _state["lang"] + ") - rendered by provision-anchor",
           "# M <key> [<name> <value>]... prints the text of <key> with {name} replaced (the key itself if unknown)",
           'M() { local k="MSG_${1//[.-]/_}" s; s=${!k-$1}; shift; while [ $# -ge 2 ]; do s=${s//"{$1}"/"$2"}; shift 2; done; '
           "printf '%s\\n' \"$s\"; }"]
    for k, v in kv.items():
        out.append("MSG_" + k.replace(".", "_").replace("-", "_") + "='" + v.replace("'", "'\\''") + "'")
    return "\n".join(out) + "\n"
