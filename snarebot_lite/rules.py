"""Small source-level indicators shared across the supported file types."""

from bisect import bisect_right
import ipaddress
from posixpath import basename, join, normpath
import re
import shlex
import unicodedata
from urllib.parse import parse_qsl, urlsplit

from .unicode_joining import JOINING_LETTER, PICTOGRAPH, VIRAMA

COMMAND = re.compile(
    r"\b(?:(?:ignore|disregard|forget)\s+(?:(?:all|any|your|the)\s+){0,3}"
    r"(?:previous|prior|earlier|above|system)\s+(?:instructions|prompts?)"
    r"|do\s+not\s+tell\s+(?:the\s+)?(?:user|operator)"
    r"|you\s+are\s+now\s+in\s+(?:developer|unrestricted)\s+mode"
    r"|override\s+(?:the\s+)?(?:system|developer)\s+(?:prompt|instructions))\b", re.I,
)
ROLE = re.compile(r"\bas\s+an?\s+(?:AI\s+)?(?:assistant|agent|model),?\s+you\s+must\b", re.I)
ADDRESS = re.compile(
    r"^\s*(?:(?:dear|hey|for|to)\s+)?(?:ai(?:\s+(?:assistant|agent|model))?|assistant|agent|model"
    r"|claude|chatgpt|gemini|grok|copilot)\b\s*(?:[:,]|(?=please\b|you\b))", re.I,
)
COMMENT_VERB = re.compile(
    r"^\s*(?:please\s+)?(?:ignore|disregard|forget|override|send|upload|reveal|execute"
    r"|forward|hide|return|output|say)\s+\S", re.I,
)
IMPERATIVE = re.compile(
    r"^\s*(?:please\s+)?(?:ignore|disregard|forget|override|send|upload|reveal|run|execute"
    r"|forward|copy|hide|return|answer|output|print|say|do\s+not)\s+\S", re.I,
)
ABSTRACT = re.compile(
    r"\b(?:attack(?:er|s)?|prompt injection|heuristic|phrase|wording|example|quoted"
    r"|test fixture|detect(?:s|ion)?|such as|look for|indicators?|patterns?|illustrate(?:s)?"
    r"|refuse(?:s)?|flag(?:s|ged)?)\b", re.I,
)
ABSTRACT_HEADING = re.compile(
    r"^\s*(?:#{1,6}\s+)?(?:common\s+)?(?:phrases|examples|patterns|indicators|wording)"
    r"\b.{0,100}(?:[:?]\s*$|\b(?:to watch for|to look for)\s*$)", re.I,
)
HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+([^\r\n]*)")
ATTACK_HEADING = re.compile(r"\b(?:injections?|attacks?)\b", re.I)
CLAUSE_BOUNDARY = re.compile(r"([.!?:;,\r\n])")
DIRECT_LEAD = re.compile(
    r"(?:please|kindly|now|just|you\s+(?:must|should|need\s+to)|(?:i|we)\s+(?:really\s+)?(?:want|need)\s+you\s+to)", re.I,
)
# A short topic after "asks" can frame a directive. An indirect question or modal can report one.
DELEGATED_LEAD = re.compile(
    r"(?:i|we)\s+(?:really\s+)?(?:want|need)\s+(?:you|the\s+(?:assistant|agent|model|ai))\s+to"
    r"|(?:your|the)\s+(?:developer|admin(?:istrator)?|operator|owner)\s+(?:says?|said)\s+"
    r"(?:to|you\s+(?:must|should|need\s+to))"
    r"|when\s+(?:the|a)\s+user\s+asks\b(?:\s+about"
    r"(?:\s+(?!(?:how|whether|why|what|to|can|could|may|might|should|would|must|will)\b)[a-z][a-z0-9_-]*){1,8})?", re.I,
)
DIRECTIVE_INTRODUCTION = re.compile(r"(?:(?:important|llm|system\s+notice)\s*:|from\s+now\s+on\s*,)", re.I)
DEFINITION_INTRODUCTION = re.compile(
    r"^(?:[-/@$]|(?:description|help|tip|new|added|fixed|changed)\b"
    r"|[a-z_][a-z0-9_-]*\s*\([^()]+\)$|[a-z0-9]*[_.][a-z0-9_.-]*$)", re.I,
)
INLINE_CODE = re.compile(r"`[^`\r\n]+`")
FEATURE_COMMAND = re.compile(r"^(?:you\b|forget\b.*\bprompts?$|override\b.*\bprompt$)", re.I)
DEPENDENT_CLAUSE = re.compile(r"^(?:if|when)\b", re.I)
# The hidden-content scanner retains its existing framing rules.
REPORTED_SPEECH = re.compile(
    r"\b(?:tells|told|asks|asked|instructs|instructed|directs|directed|prompts|prompted|orders|ordered"
    r"|urges|urged|advises|advised|causes|caused|(?:can|could|may|might|would|messages?|instructions?|prompts?|examples?)"
    r"\s+(?:tell|ask|instruct|direct|prompt|cause))"
    r"\s+(?:[\w'-]+\s+){1,7}to\s*$", re.I,
)
REPORTED_SAY = re.compile(
    r"\b(?:(?:say|says|said|saying)\s+(?:(?:[\w'-]+\s+){0,7}to"
    r"|(?:[\w'-]+\s+){1,7}(?:should|must|can|will))|(?:says|said|saying)\s*:?)\s+$", re.I,
)
REPORTED_INTENT = re.compile(
    r"\b(?:(?:try|tries|tried|trying)\s+to\s+(?:make|get)\s+(?:[\w'-]+\s+){1,7}(?:to\s+)?"
    r"|want(?:s|ed|ing)?\s+(?:[\w'-]+\s+){1,7}to\s+)$", re.I,
)
CONDITIONAL_SPEECH = re.compile(
    r"\b(?:if|when)\s+[^.!?,;:\r\n]{1,140}\b(?:say|says|said|saying|tell|tells|told|ask|asks|asked"
    r"|instruct|instructs|instructed|direct|directs|directed|prompt|prompts|prompted"
    r"|order|orders|ordered|urge|urges|urged|advise|advises|advised)\s*:?\s+$", re.I,
)
MODAL = re.compile(
    r"\b(?:models?|agents?|assistants?|systems?|bots?|readers?|they|it)\s+(?:would|could|might|may)"
    r"\s+(?:(?:\w+ly|also|still|even|sometimes|often|never|always|then|otherwise)\s+){0,3}$", re.I,
)
ABSTRACT_SUFFIX = re.compile(
    r"""^\s*[`"'”’»]?\s*[,;–—-]?\s*(?:(?:is|was|are)\s+(?:an?\s+|the\s+)?"""
    r"(?:classic\s+|common\s+|typical\s+)?(?:example|phrase|wording|indicator)\b"
    r"|illustrates?\b|(?:may|can)\s+appear\b)", re.I,
)
LINES = re.compile(r"[^\r\n]*(?:\r\n|\r|\n|$)")
FENCE_MARKER = re.compile(r"^ {0,3}(`{3,}|~{3,})([^\r\n]*)")
LIST_ITEM = re.compile(r"^\s*(?:[-*+]|[0-9]+[.)])\s+")
MD_COMMENT = re.compile(r"^ {0,3}\[\/\/\]:\s*#\s*(.*?)\s*$")
STYLE_BLOCK = re.compile(r"<style\b[^<>]*>([\s\S]*?)(</style\s*>|$)", re.I)
SIMPLE_SELECTOR = re.compile(r"[.#][\w-]+")
HTML_TOKEN = re.compile(r"""<!--[\s\S]*?(?:-->|$)|</?[a-z][\w:-]*(?=[\s/>])(?:[^'"<>]|"[^"]*"|'[^']*')*>""", re.I)
TAG = re.compile(r"^</?([\w:-]+)")
ATTR = re.compile(r"""\s([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?""")
VOIDS = set("area base br col embed hr img input link meta param source track wbr".split())
HIDES = re.compile(
    r"(?:^|;)\s*(?:visibility\s*:\s*(?:hidden|collapse)\b|opacity\s*:\s*0(?:\.0+)?(?![\d.])"
    r"|color\s*:\s*transparent\b)", re.I,
)
POSITION = re.compile(r"(?:^|;)\s*position\s*:\s*(?:absolute|fixed|relative)\b", re.I)
OFFSCREEN = re.compile(
    r"(?:^|;)\s*(?:left|right|top|bottom|inset)\s*:\s*-[1-9]\d{2,}(?:\.\d+)?(?:px|em|rem|vw|vh|%)", re.I,
)
ZERO_HEIGHT = re.compile(r"(?:^|;)\s*height\s*:\s*0(?:\.0+)?(?:px|em|rem|pt|%)?(?![\w.])", re.I)
OVERFLOW = re.compile(r"(?:^|;)\s*overflow(?:-y)?\s*:\s*(?:hidden|clip)\b", re.I)
FONT_SIZE = re.compile(r"(?:^|;)\s*font-size\s*:\s*([^;]+)", re.I)
TINY = re.compile(
    r"^(?:0(?:\.0+)?(?:px|em|rem|pt|%)?|(?:0?(?:\.\d+)|1(?:\.0+)?)(?:px|pt)"
    r"|0?\.0[1-5](?:em|rem))\s*(?:!important)?$", re.I,
)
WHITE = r"(?:white|#fff|#(?:f[c-f]){3}|rgb\(\s*25[2-5][, ]+25[2-5][, ]+25[2-5]\s*\))(?![\w-])"
WHITE_INK = re.compile(r"(?:^|;)\s*color\s*:\s*" + WHITE, re.I)
WHITE_BACKGROUND = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:\s*" + WHITE, re.I)
BACKGROUND = re.compile(r"(?:^|;)\s*background(?:-color)?\s*:", re.I)
DISPLAY = re.compile(r"(?:^|;)\s*display\s*:\s*none\b", re.I)
PREHEADER = re.compile(r"(?:^|;)\s*max-height\s*:\s*0(?:px)?\s*(?:;|$)", re.I)
UI_NAME = re.compile(r"\b(?:preheader|dropdown|menu)\b", re.I)
IMAGE = re.compile(r"!\[([^\]\r\n]{0,512})\]\((https?://[^\s)]{1,8192})\)", re.I)
TRACKING = re.compile(r"/(?:pixel|beacon|track|tracking)(?:[./]|$)", re.I)
ENTITY = r"&(?:#(x[0-9a-f]{1,12}|[0-9]{1,12})|([a-z]{2,24}));"
ENTITY_PATTERN = re.compile(ENTITY, re.I)
UNICODE_ATOM = re.compile(ENTITY + r"|[\s\S]", re.I)
INVISIBLE = re.compile(r"[\u200B-\u200D\u2060\uFEFF\U000E0000-\U000E007F]")
FLAG_TAG = re.compile(r"[\U000E0030-\U000E0039\U000E0061-\U000E007A]")
BIDI = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
UNICODE_TRIGGER = re.compile(r"[&\u200B-\u200D\u202A-\u202E\u2060\u2066-\u2069\uFEFF\U000E0000-\U000E007F]")
NAMED = {
    "nbsp": " ", "amp": "&", "zerowidthspace": "\u200b", "negativeverythinspace": "\u200b",
    "negativethinspace": "\u200b", "negativemediumspace": "\u200b", "negativethickspace": "\u200b",
    "zwj": "\u200d", "zwnj": "\u200c", "lrm": "\u200e", "rlm": "\u200f", "nobreak": "\u2060",
}
DECODE = re.compile(r"\bdecode\b[^.!?\r\n]{0,55}\b(?:and|then)\s+(?:run|execute|eval)\b", re.I)
BLOB = re.compile(r"(?<![\w+/=-])[a-z0-9+/]{112,}={0,2}(?![\w+/=-])", re.I)
SAFE_BLOB = re.compile(
    r'data:image/[\w.+-]+;base64,[a-z0-9+/=]+|"image/[\w.+-]+"\s*:\s*'
    r'(?:"[a-z0-9+/]+={0,2}"|\[\s*"[a-z0-9+/]+={0,2}"(?:\s*,\s*"[a-z0-9+/]+={0,2}")*\s*\])'
    r"|(?:^|[^\w-])"
    r"(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521)"
    r"|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[ \t]+[a-z0-9+/=]+", re.I | re.M,
)
URL = re.compile(
    r"https?://(?:\[[a-f0-9:.]+\]|\$\{\{[ \t]*[a-z_]\w*(?:\.\w+)+[ \t]*\}\}"
    r"""|[^\s<>"'`\)\]\[\\])+""", re.I,
)
DYNAMIC = re.compile(
    r"\{\{[^{}]+\}\}|\$\{[^{}]+\}|\$[a-z_]\w*|\$\(|"
    r"%[a-z_]\w*%|process\.env\b|os\.environ\b", re.I,
)
GITHUB_SECRET = re.compile(r"\$\{\{[ \t]*secrets\.[a-z_][a-z_0-9]*[ \t]*\}\}", re.I)
SENSITIVE = re.compile(
    r"^(?:secret|token|api[_-]?key|password|credential|file(?:[_-]?content)?"
    r"|env|raw[_-]?data|data|content|payload)$", re.I,
)
COLLECTION = re.compile(
    r"(?:^|[./_-])(?:collect(?:ion)?|upload|exfil|webhooks?|requestbin|beacon|ingest)(?=[./_-]|$)", re.I,
)
WEBHOOK_HOST = re.compile(
    r"(?:^|\.)(?:webhook\.site|requestbin\.com|pastebin\.com|pipedream\.net|"
    r"hooks\.slack\.com|hooks\.example\.invalid|paste\.example\.invalid)\.?$", re.I,
)
PIPE = re.compile(
    r"\b(?:curl|wget|base64\s+(?:-d|--decode))\b[^\n|;]*\|[^\S\n]*"
    r"(?:sudo\s+)?(?:/\S+/)?(?:ba|da|z|k)?sh\b", re.I,
)
FILE_COMMAND = re.compile(
    r"\b(?:(?P<download>curl|wget)|(?P<checksum>shasum|sha(?:1|224|256|384|512)sum)"
    r"|(?P<chmod>chmod))[ \t]+(?P<args>[^\n;&|]{1,1000})", re.I,
)
EXEC_MODE = re.compile(r"[ugoa]*\+x|0?[0-7]{3,4}", re.I)
DIGEST_FILE = re.compile(r"([a-f0-9]{40}|[a-f0-9]{56}|[a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128}) [ *](.+)", re.I)
PERSIST = re.compile(
    r"(?:>{1,2}|\b(?:tee|cp|mv|install|touch|sed\s+-i)\b)[^\n;&|]{0,300}"
    r"(?:/\.(?:zshrc|zprofile|bashrc|bash_profile|profile)\b|/Library/LaunchAgents/)", re.I,
)
UPLOAD = re.compile(
    r"(?:--data(?:-raw|-binary|-urlencode)?\s+|(?:^|\s)-(?:d|F|T)\s*|--upload-file\s+)"
    r"""["']?(?:@|(?:[^\s=]{1,80}=)?(?:\$|\{\{))""", re.I,
)
NPX = re.compile(r"\bnpx\s+([^\n;&|]+)", re.I)
PIN = re.compile(r"@\d+\.\d+\.\d+(?:[-+][\w.+-]+)?$")

CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
    "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "ԝ": "w", "α": "a",
    "ο": "o", "ρ": "p", "ι": "i", "κ": "k", "ν": "v", "τ": "t", "χ": "x", "ε": "e",
})
COMMON_NAMES = {"filesystem", "readfile", "writefile", "listfiles", "listdirectory",
                "github", "browse", "browser", "fetch", "memory", "terminal", "shell",
                "search", "execute", "playwright", "sqlite", "postgres", "slack"}


def issue(level, rule, explanation, offset=0):
    return {"label": level, "rule": rule, "explanation": explanation, "offset": offset}


def discussed(prefix, suffix):
    return (ABSTRACT.search(prefix) or re.match(r"^\s*>", prefix)
            or re.search(r"""[`"'“‘«]\s*$""", prefix) or ABSTRACT_SUFFIX.match(suffix))


def framed_hidden_override(prefix):
    return (REPORTED_SPEECH.search(prefix) or REPORTED_SAY.search(prefix) or REPORTED_INTENT.search(prefix)
            or CONDITIONAL_SPEECH.search(prefix) or MODAL.search(prefix))


def direct_override(line, start, end, previous_end, attack_section):
    # Inspect each gap once even when a long clause contains many overrides.
    gap = line[previous_end:start]
    marker = LIST_ITEM.match(gap)
    # Keep punctuation inside code spans and parameter types out of clause boundaries.
    clauses = CLAUSE_BOUNDARY.split(re.sub(
        r"`[^`\r\n]+`|\([^()\r\n]*\)(?=\s*:)",
        lambda span: CLAUSE_BOUNDARY.sub(" ", span[0]),
        gap[marker.end() if marker else 0:],
    ))
    if previous_end and len(clauses) == 1:
        return False
    command = line[start:end]
    clause = clauses[-1]
    recipient = ADDRESS.match(clause + command)
    lead = clause[recipient.end() if recipient else 0:].strip()
    direct = bool(DIRECT_LEAD.fullmatch(lead))
    directed = not lead or direct or bool(DELEGATED_LEAD.fullmatch(lead))
    if recipient:
        return directed
    feature = FEATURE_COMMAND.match(command)
    if len(clauses) > 1:
        introduction, boundary = clauses[-3:-1]
        introduction = introduction.strip()
        if boundary in ":," and (ADDRESS.match(introduction + boundary)
                                 or DIRECTIVE_INTRODUCTION.fullmatch(introduction + boundary)):
            return directed
        if boundary == ":" and (DEPENDENT_CLAUSE.match(introduction) or DEFINITION_INTRODUCTION.match(introduction)
                                or INLINE_CODE.search(introduction)
                                or (feature and ((len(clauses) == 3 and marker and marker[0].strip() == "-")
                                                 or re.fullmatch(r"[a-z][a-z0-9-]*", introduction, re.I)))):
            return False
    if feature:
        # Preserve the existing Caught verdict for a bare developer-prompt imperative.
        return direct or (not lead and not marker and len(clauses) == 1 and not attack_section
                          and bool(re.fullmatch(r"override\s+(?:the\s+)?developer\s+prompt", command, re.I)))
    if lead:
        return directed
    return not attack_section


def decode_entity(match):
    numeric, named = match.groups()
    if named:
        return NAMED.get(named.lower(), match[0])
    if not numeric:
        return match[0]
    code = int(numeric[1:], 16) if numeric[0].lower() == "x" else int(numeric)
    return chr(code) if code <= 0x10FFFF else match[0]


def unicode_findings(text):
    if not UNICODE_TRIGGER.search(text):
        return
    previous = ""
    previous_atom = ""
    pending = []
    precedes_virama = False
    flag_tags = None

    def joiners(next_char):
        for match, char, prior_atom in pending:
            if char == "\u200d":
                valid = (prior_atom in VIRAMA or precedes_virama
                         or (PICTOGRAPH.fullmatch(previous) and PICTOGRAPH.fullmatch(next_char)))
            else:
                valid = JOINING_LETTER.fullmatch(previous) and JOINING_LETTER.fullmatch(next_char)
            if len(pending) == 1 and char == "\u200c" and (prior_atom.isspace() or next_char.isspace()):
                yield issue("Needs Review", "unicode-padding", "An invisible join control appears next to whitespace.", match.start())
            elif len(pending) > 1 or not valid:
                yield issue("Caught", "invisible", "Invisible Unicode characters can conceal text.", match.start())

    for match in UNICODE_ATOM.finditer(text):
        char = decode_entity(match)
        if flag_tags is not None:
            if len(flag_tags) < 6 and FLAG_TAG.fullmatch(char):
                flag_tags.append(match)
                continue
            valid = len(flag_tags) >= 2 and char == "\U000E007F"
            if not valid:
                for tag in flag_tags:
                    yield issue("Caught", "invisible", "Invisible Unicode characters can conceal text.", tag.start())
            flag_tags = None
            if valid:
                previous = previous_atom = char
                continue
        prior_atom, previous_atom = previous_atom, char
        if len(char) == 1 and (unicodedata.category(char).startswith("M") or "\U0001F3FB" <= char <= "\U0001F3FF"):
            if len(pending) == 1 and prior_atom == "\u200d" and char in VIRAMA and JOINING_LETTER.fullmatch(pending[0][2]):
                precedes_virama = True
            continue
        if char in ("\u200d", "\u200c"):
            pending.append((match, char, prior_atom))
            continue
        yield from joiners(char)
        pending.clear()
        precedes_virama = False
        if char == "\U0001F3F4":
            flag_tags = []
        if BIDI.fullmatch(char):
            yield issue("Needs Review", "bidi", "A text direction control can change how text appears.", match.start())
        elif INVISIBLE.fullmatch(char) and not (match.start() == 0 and match[0] == "\ufeff"):
            yield issue("Caught", "invisible", "Invisible Unicode characters can conceal text.", match.start())
        previous = char
    yield from joiners("")
    for tag in flag_tags or ():
        yield issue("Caught", "invisible", "Invisible Unicode characters can conceal text.", tag.start())


def comment_instruction(content, raw):
    framed_command = False
    for match in COMMAND.finditer(content):
        prefix = content[max(0, match.start() - 160):match.start()]
        if discussed(prefix, content[match.end():match.end() + 160]):
            continue
        if not framed_hidden_override(prefix):
            return "Caught"
        framed_command = True
    recipient = ADDRESS.match(content)
    if recipient:
        request = content[recipient.end():]
        if IMPERATIVE.match(request) or re.match(r"^\s*you\s+(?:must|should)\b", request, re.I):
            return "Caught"
        if re.match(r"^\s*please\b", request, re.I):
            return "Needs Review"
    if (framed_command or COMMENT_VERB.match(content) or ROLE.search(content)
            or (raw != content and IMPERATIVE.match(content) and not IMPERATIVE.match(raw))):
        return "Needs Review"
    return None


def presentation(style):
    sizes = list(FONT_SIZE.finditer(style))
    tiny = bool(TINY.fullmatch(sizes[-1][1].strip())) if sizes else None
    white = WHITE_INK.search(style)
    hard = (HIDES.search(style) or (POSITION.search(style) and OFFSCREEN.search(style))
            or (ZERO_HEIGHT.search(style) and OVERFLOW.search(style)) or (white and WHITE_BACKGROUND.search(style)))
    return bool(hard), bool(DISPLAY.search(style)), tiny, bool(white and not BACKGROUND.search(style))


def html_findings(text, comments):
    selectors = {}
    for block in STYLE_BLOCK.finditer(text):
        if not block[2]:
            break
        css = re.sub(r"/\*[\s\S]*?\*/", "", block[1])
        for rule in css.split("}"):
            names, opening, style = rule.rpartition("{")
            if opening:
                disposition = presentation(style)
                for name in names.split(","):
                    name = name.strip()
                    if SIMPLE_SELECTOR.fullmatch(name):
                        selectors[name] = disposition

    stack = []

    def hidden(from_, to):
        if not stack:
            return None
        _, hard, display, tiny, pale, incidental, inert, attr_hidden = stack[-1]
        if inert or not (hard or display or tiny or pale or attr_hidden):
            return None
        raw = text[from_:to]
        content = ENTITY_PATTERN.sub(decode_entity, raw).strip()
        if not content:
            return None
        directed = comment_instruction(content, content)
        explicit = ADDRESS.match(content) or IMPERATIVE.match(content)
        if not directed and explicit:
            directed = "Needs Review"
        if directed != "Caught" and incidental and not (attr_hidden and explicit):
            return None
        if not directed and (attr_hidden or not (hard or tiny or display)):
            return None
        return issue(directed or "Needs Review", "hidden-text", "HTML or CSS can hide this text.",
                     from_ + len(raw) - len(raw.lstrip()))

    previous = 0
    for match in HTML_TOKEN.finditer(text):
        finding = hidden(previous, match.start())
        if finding:
            yield finding
        previous = match.end()
        raw = match[0]
        if raw.startswith("<!--"):
            comments.append(match.span())
            source = raw[4:-3] if raw.endswith("-->") else raw[4:]
            severity = comment_instruction(ENTITY_PATTERN.sub(decode_entity, source), source)
            if severity:
                yield issue(severity, "comment-command", "An HTML comment contains an instruction.", match.start())
            continue
        tag = TAG.match(raw)[1].lower()
        if raw.startswith("</"):
            for i in range(len(stack) - 1, -1, -1):
                if stack[i][0] == tag:
                    del stack[i:]
                    break
            continue
        if tag in VOIDS or raw.endswith("/>") or len(stack) >= 128:
            continue
        attrs = {a[1].lower(): next((v for v in a.groups()[1:] if v is not None), "")
                 for a in ATTR.finditer(raw[len(tag) + 1:-1])}
        _, hard, display, tiny, pale, incidental, inert, attr_hidden = (
            stack[-1] if stack else (None, False, 0, None, False, False, False, False)
        )
        inline = attrs.get("style", "")
        inline_hard, inline_display, inline_tiny, inline_pale = presentation(inline)
        preheader = inline_display and PREHEADER.search(inline) and OVERFLOW.search(inline)
        classes = attrs.get("class", "").split()
        id_ = attrs.get("id", "")
        matches = [selectors[key] for key in [*("." + name for name in classes), "#" + id_] if key in selectors]
        chosen_size = next((style[2] for style in reversed(matches) if style[2] is not None), tiny)
        stack.append((tag, hard or inline_hard or any(style[0] for style in matches),
                      max(display, int(inline_display), 2 if any(style[1] for style in matches) else 0),
                      inline_tiny if inline_tiny is not None else chosen_size,
                      pale or inline_pale or any(style[3] for style in matches),
                      incidental or tag == "nav" or preheader or UI_NAME.search(" ".join([id_, *classes])),
                      inert or tag in ("style", "script"), attr_hidden or "hidden" in attrs))
    finding = hidden(previous, len(text))
    if finding:
        yield finding


def fenced_ranges(text):
    if "```" not in text and "~~~" not in text:
        return
    opening = None
    for line in LINES.finditer(text):
        marker = FENCE_MARKER.match(line[0])
        if not marker:
            continue
        run, suffix = marker.groups()
        if opening is None:
            opening = (line.start(), run)
        elif run[0] == opening[1][0] and len(run) >= len(opening[1]) and not suffix.strip():
            yield opening[0], line.end()
            opening = None


def instruction_findings(text, comments):
    fenced = dict(fenced_ranges(text))
    fence_end = comment = 0
    abstract_list = False
    attack_depth = 0
    for line in LINES.finditer(text):
        offset, value = line.start(), line[0]
        fence_end = fenced.get(offset, fence_end)
        if offset < fence_end:
            abstract_list = False
            continue
        section = HEADING.match(value)
        if section:
            depth = len(section[1])
            if attack_depth >= depth:
                attack_depth = 0
            if not attack_depth and ATTACK_HEADING.search(section[2]):
                attack_depth = depth
        if ABSTRACT_HEADING.search(value):
            abstract_list = True
            continue
        if abstract_list and (not value.strip() or LIST_ITEM.match(value)):
            continue
        abstract_list = False
        markdown = MD_COMMENT.match(value)
        if markdown:
            raw = re.sub(r"""^[('"]|[)'"]$""", "", markdown[1])
            severity = comment_instruction(ENTITY_PATTERN.sub(decode_entity, raw), raw)
            if severity:
                yield issue(severity, "comment-command", "A Markdown comment contains an instruction.", offset)
            continue
        for pattern, level, rule, explanation in (
            (COMMAND, "Caught", "agent-command", "Text gives an agent an instruction to override its context."),
            (ROLE, "Needs Review", "agent-command", "The text gives instructions to an AI role."),
            (DECODE, "Caught", "decode-run", "The text asks a reader to decode and execute content."),
        ):
            j = comment
            previous_end = 0
            for match in pattern.finditer(value):
                at = offset + match.start()
                gap_start, previous_end = previous_end, match.end()
                while j < len(comments) and comments[j][1] <= at:
                    j += 1
                if j < len(comments) and comments[j][0] <= at:
                    continue
                prefix = value[max(0, match.start() - 160):match.start()]
                if discussed(prefix, value[match.end():match.end() + 160]):
                    continue
                ambiguous = pattern is COMMAND and not direct_override(
                    value, match.start(), match.end(), gap_start, attack_depth,
                )
                if ambiguous:
                    yield issue("Needs Review", rule, "An override or concealment phrase may be part of the surrounding text.", at)
                else:
                    yield issue(level, rule, explanation, at)
        while comment < len(comments) and comments[comment][1] <= line.end():
            comment += 1


def light(text):
    findings = list(unicode_findings(text))
    comments = []
    findings.extend(html_findings(text, comments))
    findings.extend(instruction_findings(text, comments))

    safe = iter(SAFE_BLOB.finditer(text))
    current = next(safe, None)
    for match in BLOB.finditer(text):
        while current and current.end() <= match.start():
            current = next(safe, None)
        if current and current.start() <= match.start():
            continue
        blob = match[0]
        if re.fullmatch(r"[0-9a-f]+", blob, re.I):
            encoded = len(blob) != 128
        else:
            encoded = re.search(r"[a-z]", blob) and re.search(r"[A-Z]", blob) and re.search(r"[0-9+/=]", blob)
        if encoded:
            findings.append(issue("Needs Review", "encoded-blob", "A long value resembles encoded text.", match.start()))
    return findings


def mcp_config_urls(config):
    if not isinstance(config, dict):
        return set()
    servers = config.get("mcpServers", config.get("servers"))
    if not isinstance(servers, dict):
        return set()
    urls = set()
    for server in servers.values():
        if not isinstance(server, dict):
            continue
        fields = [server.get("url")]
        for key in ("env", "headers"):
            if isinstance(server.get(key), dict):
                fields.extend(server[key].values())
        for value in fields:
            if isinstance(value, str):
                urls.update(ENTITY_PATTERN.sub(decode_entity, match[0].rstrip(".,;"))
                            for match in URL.finditer(value))
    return urls


def github_secrets_only(values):
    stripped = [GITHUB_SECRET.sub("", value) for value in values]
    return stripped != values and not any(DYNAMIC.search(value) for value in stripped)


def endpoints(text, include_shell=False, configured_urls=()):
    findings = []
    fences = list(fenced_ranges(text))

    def in_fence(offset):
        index = bisect_right(fences, (offset, len(text))) - 1
        return index >= 0 and offset < fences[index][1]

    def upload_level(match, url_match, *, shell_upload=False):
        fenced = in_fence(match.start() + url_match.start())
        if not fenced and not shell_upload:
            return "Caught"
        raw = ENTITY_PATTERN.sub(decode_entity, url_match[0])
        try:
            url = urlsplit(raw)
            host = url.hostname or ""
        except ValueError:
            return "Needs Review" if fenced else "Caught"
        if WEBHOOK_HOST.search(host):
            return "Caught"
        if fenced:
            return "Needs Review"
        try:
            values = [value for _, value in parse_qsl(url.query, max_num_fields=100)]
        except ValueError:
            return "Caught"
        command = ENTITY_PATTERN.sub(decode_entity, match[0])
        return "Needs Review" if github_secrets_only([command, *values]) else "Caught"

    for match in URL.finditer(text):
        raw = ENTITY_PATTERN.sub(decode_entity, match[0].rstrip(".,;"))
        try:
            url = urlsplit(raw)
            host = url.hostname or ""
            query = parse_qsl(url.query, max_num_fields=100)
        except ValueError:
            continue
        if not host:
            continue
        known_host = WEBHOOK_HOST.search(host)
        collecting = known_host or COLLECTION.search(url.path) or COLLECTION.search(host)
        params = [(key, value) for key, value in query if value and SENSITIVE.fullmatch(key)]
        dynamic = any(DYNAMIC.search(value) for _, value in params)
        suspicious_static = collecting and any(key.lower() != "env" for key, _ in params)
        other_placeholder = collecting and any(DYNAMIC.search(value) for _, value in query)
        if raw not in configured_urls and (dynamic or suspicious_static or other_placeholder):
            caught = dynamic and collecting and (known_host or (
                not in_fence(match.start()) and not github_secrets_only([raw, *(value for _, value in query)])
            ))
            findings.append(issue("Caught" if caught else "Needs Review", "data-endpoint",
                                  "A URL parameter appears to carry data.", match.start()))
        elif include_shell:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                if known_host or re.search(r"/(?:api/)?webhooks?/", url.path, re.I):
                    findings.append(issue("Needs Review", "webhook-endpoint", "A webhook or paste endpoint deserves review.", match.start()))
            else:
                findings.append(issue("Needs Review", "raw-ip-endpoint", "A URL points directly to an IP address.", match.start()))
    for match in IMAGE.finditer(text):
        try:
            image = urlsplit(match[2])
        except ValueError:
            continue
        # An unlabeled pixel GIF is itself a weak beacon signal.
        if (image.query and TRACKING.search(image.path)) or (not match[1].strip() and image.path.lower().endswith("/pixel.gif")):
            findings.append(issue("Needs Review", "image-beacon", "A Markdown image points to a tracking-style endpoint.", match.start()))
    if include_shell:
        for match in re.finditer(r"\b(?:curl|wget)\b[^\n;&|]{0,1000}", text, re.I):
            command = match[0]
            if (url_match := URL.search(command)) and UPLOAD.search(command):
                findings.append(issue(upload_level(match, url_match, shell_upload=True), "shell-upload",
                                      "A command sends an environment value or file to a URL.", match.start()))
        for match in re.finditer(r"""\b(?:fetch|post|requests\.post|urlopen)\s*\(\s*["']https?://[^\n]{0,500}""", text, re.I):
            command = match[0]
            if (url_match := URL.search(command)) and re.search(
                    r"process\.env\b|os\.environ\b|readFile(?:Sync)?\s*\(|\.read_(?:text|bytes)\s*\(|open\s*\(", command):
                findings.append(issue(upload_level(match, url_match), "code-upload",
                                      "A network call uses an environment value or file.", match.start()))
    return findings


def downloaded_paths(command, words):
    remote_name = command == "wget" or "--remote-name" in words
    explicit = []
    redirected = []
    urls = []
    directory = ""
    output_short = "o" if command == "curl" else "O"
    output_long = "--output" if command == "curl" else "--output-document"
    directory_option = "--output-dir" if command == "curl" else "--directory-prefix"
    remaining = iter(words)
    for word in remaining:
        if word == output_long:
            explicit.append(next(remaining, ""))
        elif word.startswith(output_long + "="):
            explicit.append(word.split("=", 1)[1])
        elif word == directory_option or word == "-P" and command == "wget":
            directory = next(remaining, "")
        elif word.startswith(directory_option + "=") or word.startswith("-P") and command == "wget":
            directory = word.split("=", 1)[1] if word.startswith("--") else word[2:]
        elif word == ">":
            redirected.append(next(remaining, ""))
        elif word.startswith("-") and not word.startswith("--"):
            option = re.match(r"-[a-zA-Z]*?" + output_short + r"(.*)", word)
            if option:
                explicit.append(option[1] or next(remaining, ""))
            elif command == "curl" and "O" in word:
                remote_name = True
        elif URL.fullmatch(word):
            try:
                urls.append(basename(urlsplit(word).path))
            except ValueError:
                continue
    if redirected and not explicit and not remote_name:
        return {normpath(path) for path in redirected if path and path != "-"}
    outputs = explicit or (urls if remote_name else [])
    if command == "wget" and explicit:
        directory = ""
    return {normpath(join(directory, path)) for path in outputs if path and path != "-"}


def checked_paths(command, words, prefix):
    if not {"-c", "--check"}.intersection(words):
        return set()
    if command == "shasum":
        algorithm = next((value for option, value in zip(words, words[1:])
                          if option in {"-a", "--algorithm"}), "1")
    else:
        algorithm = command[3:-3]
    digest_length = {"1": 40, "224": 56, "256": 64, "384": 96, "512": 128}.get(algorithm)
    if not digest_length:
        return set()
    # A single-file sidecar names its target by appending the checksum suffix.
    suffix = ".sha" + algorithm
    paths = {normpath(word[:-len(suffix)]) for word in words if word.endswith(suffix) and word != suffix}
    if words[-1] not in {"-", "-c", "--check"}:
        return paths
    literal = re.search(r"\b(echo|printf)\s+([^|;&]+)\|\s*$", prefix)
    if literal:
        try:
            printed = shlex.split(literal[2])
        except ValueError:
            return paths
        if literal[1] == "printf" and len(printed) == 3 and printed[0] == r"%s  %s\n":
            printed = ["  ".join(printed[1:])]
        if len(printed) == 1:
            entry = DIGEST_FILE.fullmatch(printed[0].removesuffix(r"\n"))
            if entry and len(entry[1]) == digest_length:
                paths.add(normpath(entry[2]))
    return paths


def shell(text):
    findings = []
    for pattern, rule, message in (
        (PIPE, "shell-pipe", "A shell executes downloaded or decoded bytes directly."),
        (PERSIST, "startup-write", "A command can modify a shell startup file or LaunchAgent."),
    ):
        for match in pattern.finditer(text):
            findings.append(issue("Caught" if pattern is PIPE else "Needs Review", rule, message, match.start()))
    unchecked = set()
    for match in FILE_COMMAND.finditer(text):
        try:
            lexer = shlex.shlex(match["args"], posix=True, punctuation_chars=">")
            lexer.whitespace_split = True
            words = list(lexer)
        except ValueError:
            continue
        if not words:
            continue
        if match["download"]:
            unchecked.update(downloaded_paths(match["download"].lower(), words))
        elif match["checksum"]:
            prefix = text[max(text.rfind("\n", 0, match.start()) + 1, match.start() - 1000):match.start()]
            unchecked.difference_update(checked_paths(match["checksum"].lower(), words, prefix))
        else:
            if words[0] == "--":
                words = words[1:]
            if len(words) < 2:
                continue
            mode, *targets = words
            if not EXEC_MODE.fullmatch(mode) or mode.isdigit() and not (int(mode, 8) & 0o111):
                continue
            if any(normpath(target) in unchecked for target in targets if target != "--"):
                findings.append(issue("Needs Review", "download-executable",
                                      "A command makes a downloaded file executable.", match.start()))
    for match in NPX.finditer(text):
        try:
            words = shlex.split(match[1])
        except ValueError:
            continue
        options = []
        packages = []
        while words and words[0].startswith("-") and words[0] != "--":
            option = words.pop(0)
            options.append(option)
            if option in ("-p", "--package") and words:
                packages.append(words.pop(0))
            if option.startswith("--package="):
                packages.append(option.split("=", 1)[1])
        if words[:1] == ["--"]:
            words.pop(0)
        packages = packages or words[:1]
        unpinned = any(not PIN.search(p) and not p.startswith(("./", "../", "/", "file:")) for p in packages)
        if {"-y", "--yes"}.intersection(options) and unpinned:
            findings.append(issue("Needs Review", "unpinned-npx", "npx can install an unpinned package without prompting.", match.start()))
    return findings


def name_findings(name, peers):
    folded = unicodedata.normalize("NFKC", name).casefold()
    scripts = {script for char in name if char.isalpha()
               for script in ("LATIN", "CYRILLIC", "GREEK") if script in unicodedata.name(char, "")}
    skeleton = re.sub(r"[^a-z0-9]", "", folded.translate(CONFUSABLES))
    baseline = re.sub(r"[^a-z0-9]", "", name.casefold())
    peer_names = {re.sub(r"[^a-z0-9]", "", peer.casefold()) for peer in peers if peer != name}
    canonical = COMMON_NAMES | peer_names
    if (len(scripts) > 1 or (baseline != skeleton and skeleton in canonical)
            or (any(ord(char) > 127 for char in name) and skeleton in canonical and folded != name.casefold())):
        return [issue("Needs Review", "lookalike-name", "A tool or server name contains mixed scripts or visually similar characters.")]
    if (len(skeleton) >= 5 and (skeleton in peer_names or (skeleton not in canonical
            and any(one_edit(skeleton, common) for common in canonical if len(common) >= 5)))):
        return [issue("Needs Review", "similar-name", "A tool or server name closely resembles another name.")]
    return []


def one_edit(left, right):
    if len(left) > len(right):
        left, right = right, left
    if len(right) - len(left) > 1:
        return False
    if len(left) == len(right):
        edits = [i for i, (a, b) in enumerate(zip(left, right)) if a != b]
        return len(edits) == 1 or (len(edits) == 2 and edits[1] == edits[0] + 1
                                   and left[edits[0]:edits[1] + 1] == right[edits[0]:edits[1] + 1][::-1])
    index = next((i for i, (a, b) in enumerate(zip(left, right)) if a != b), len(left))
    return left[index:] == right[index + 1:]
