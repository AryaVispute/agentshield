"""Splits HTML into the text a person sees and the text a person does not see."""

from collections import Counter
from html.parser import HTMLParser

# Tags that never have a closing tag.
VOID = frozenset(
    "area base br col embed hr img input link meta source track wbr param".split()
)
# Tags that start a new line. Other tags add nothing, so "ig<b>nore</b>" reads as "ignore".
BLOCK = frozenset(
    "address article aside blockquote body br dd div dl dt fieldset figure footer form h1 h2 h3 "
    "h4 h5 h6 header hr li main nav ol p pre section table td th tr ul".split()
)


def _hides(style: str) -> bool:
    """True if a CSS declaration block makes text invisible."""
    for declaration in style.lower().split(";"):
        name, _, value = declaration.partition(":")
        name = name.strip()
        value = value.replace("!important", "").strip()
        if (name, value) in {("display", "none"), ("visibility", "hidden")}:
            return True
        if name in {"opacity", "font-size"} and value.rstrip("pxtem%").strip("0.") == "":
            if "0" in value:
                return True
        if name in {"left", "top", "text-indent"} and value.startswith("-"):
            number = value[1:].rstrip("pxtem%")
            if number.isdigit() and int(number[:6]) >= 999:  # pushed off the screen
                return True
    return False


class _Css(HTMLParser):
    """First pass: collect the <style> text, which may come after the elements it hides."""

    def __init__(self):
        super().__init__()
        self.in_style = False
        self.parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.in_style = tag == "style"

    def handle_endtag(self, tag):
        self.in_style = False

    def handle_data(self, data):
        if self.in_style:
            self.parts.append(data)


def _hidden_selectors(css: str) -> set[str]:
    """Simple selectors only (tag, .class, #id) whose rule hides text."""
    selectors: set[str] = set()
    # split, not a regex: a regex here is slow on CSS with no braces.
    for block in css.split("}"):
        head, brace, body = block.rpartition("{")
        if brace and _hides(body):
            head = head.rpartition("{")[2]  # inside @media { ... }
            selectors.update(part.strip().lower() for part in head.split(","))
    return selectors


class _Splitter(HTMLParser):
    def __init__(self, hidden_selectors: set[str]):
        super().__init__()
        self.hidden_selectors = hidden_selectors
        self.stack: list[tuple[str, bool]] = []  # (tag, does it hide its content)
        self.open_tags: Counter[str] = Counter()
        self.hiding = 0  # how many open elements hide their content
        self.skipping = False  # inside <script> or <style>
        self.visible: list[str] = []
        self.hidden: list[str] = []

    def _hides_element(self, tag, attrs) -> bool:
        values = {name: value or "" for name, value in attrs}
        if tag == "template" or "hidden" in values or _hides(values.get("style", "")):
            return True
        if not self.hidden_selectors:
            return False
        names = [tag, "#" + values.get("id", "").lower()]
        names += ["." + name for name in values.get("class", "").lower().split()]
        return any(name in self.hidden_selectors for name in names)

    def _break(self, tag):
        if tag in BLOCK:
            (self.hidden if self.hiding else self.visible).append("\n")

    def handle_starttag(self, tag, attrs):
        self._break(tag)
        if tag in {"script", "style"}:
            self.skipping = True
        if tag in VOID:
            return
        hides = self._hides_element(tag, attrs)
        self.stack.append((tag, hides))
        self.open_tags[tag] += 1
        self.hiding += hides

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.skipping = False
        if self.open_tags[tag]:  # ignore a closing tag that was never opened
            while self.stack:
                closed, hides = self.stack.pop()
                self.open_tags[closed] -= 1
                self.hiding -= hides
                if closed == tag:
                    break
        self._break(tag)

    def handle_data(self, data):
        if not self.skipping:
            (self.hidden if self.hiding else self.visible).append(data)

    def handle_comment(self, data):
        self.hidden.append(f"\n{data}\n")


def split_html(html: str) -> tuple[str, str]:
    """Return (visible text, hidden text and comments)."""
    css = _Css()
    css.feed(html)
    css.close()
    splitter = _Splitter(_hidden_selectors("".join(css.parts)))
    splitter.feed(html)
    splitter.close()
    return "".join(splitter.visible), "".join(splitter.hidden)
