"""A branded email shell that any product renders its messages through.

One table-based layout with inline styles: a header with the product's logo and name, a
card holding the message blocks, an accent-coloured call-to-action button, and a footer
with the product's links and legal line. The same blocks render the plain-text
alternative, so the two parts cannot drift apart. Every value is escaped here, so a caller
passes plain strings and never markup.

Email clients drop SVG, apply `<style>` unevenly and invert colours in dark mode on their
own. The layout therefore keeps every colour inline, declares `color-scheme` for the
clients that honour it, and carries a `prefers-color-scheme` block, plus Outlook's
`data-ogsc` and `data-ogsb` selectors, for the clients that read one. A theme is light
first by default; a dark-first theme draws its dark palette inline for a product whose
app is dark by default, and guards it against the Gmail apps' own inversion with gradient
fills and blend-mode wrappers. Stdlib only, so it can be imported without any extra.
"""

from __future__ import annotations

import html
import re
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from typing import Final, Literal
from urllib.parse import urlsplit

__all__ = [
    "DEFAULT_ACCENT",
    "DEFAULT_DARK",
    "DEFAULT_LIGHT",
    "DEFAULT_THEME",
    "SCHEMES",
    "BulletList",
    "Button",
    "Code",
    "EmailBlock",
    "EmailBrand",
    "EmailLink",
    "EmailPalette",
    "EmailTheme",
    "Heading",
    "Inline",
    "ListItem",
    "Paragraph",
    "Quote",
    "RenderedEmail",
    "Strong",
    "normalise_hex",
    "render_email",
]

DEFAULT_ACCENT: Final = "#4b55c8"
"""The accent a product gets when it names none, the same one the consent screen defaults to."""

FONT_STACK: Final = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO_STACK: Final = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"

SCHEMES: Final = ("light", "dark")
"""The schemes a theme can draw inline: light first, or dark first."""

_HEX = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_SAFE_SCHEMES: Final = frozenset({"http", "https", "mailto"})


def normalise_hex(value: str | None) -> str | None:
    """A `#rrggbb` colour in lower case, expanding `#rgb`, or `None` when `value` is not one.

    Lenient on purpose, so a product can pass a stored, user-chosen colour straight through
    `EmailBrand.with_accent` and fall back to its own accent when the value is unusable.
    """
    if not value:
        return None
    candidate = value.strip()
    if not _HEX.match(candidate):
        return None
    digits = candidate[1:].lower()
    if len(digits) == 3:
        digits = "".join(character * 2 for character in digits)
    return f"#{digits}"


def _channels(color: str) -> tuple[int, int, int]:
    """The red, green and blue bytes of a normalised `#rrggbb` colour."""
    return int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)


def _luminance(color: str) -> float:
    """WCAG relative luminance of a normalised colour."""

    def linear(byte: int) -> float:
        channel = byte / 255
        return channel / 12.92 if channel <= 0.03928 else float(((channel + 0.055) / 1.055) ** 2.4)

    red, green, blue = (linear(byte) for byte in _channels(color))
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def _contrast(first: str, second: str) -> float:
    """WCAG contrast ratio between two normalised colours."""
    lighter, darker = sorted((_luminance(first), _luminance(second)), reverse=True)
    return (lighter + 0.05) / (darker + 0.05)


def _mix(color: str, other: str, weight: float) -> str:
    """`color` moved `weight` of the way towards `other`, as `#rrggbb`."""
    mixed = (
        round(channel + (target - channel) * weight)
        for channel, target in zip(_channels(color), _channels(other), strict=True)
    )
    return "#" + "".join(f"{channel:02x}" for channel in mixed)


def _safe_url(url: str) -> str:
    """Refuse a link whose scheme is not http, https or mailto.

    A `javascript:` or `data:` href in an email is never intended, and refusing it here means
    no template can carry one through a value it did not expect to be a URL.
    """
    scheme = urlsplit(url.strip()).scheme.lower()
    if scheme not in _SAFE_SCHEMES:
        msg = f"An email link must be http, https or mailto, not {scheme or 'relative'}: {url!r}"
        raise ValueError(msg)
    return url.strip()


def _e(value: str) -> str:
    """Escape one value for an HTML text node or a double-quoted attribute."""
    return html.escape(value, quote=True)


def _hex_or_raise(owner: str, name: str, value: str) -> str:
    """`value` as `#rrggbb`, raising with the field it came from when it is not a colour."""
    color = normalise_hex(value)
    if color is None:
        msg = f"{owner}.{name} must be a #rrggbb colour, not {value!r}."
        raise ValueError(msg)
    return color


@dataclass(frozen=True, slots=True)
class EmailPalette:
    """The neutral colours of one scheme: page behind the card, card, border, text and quotes.

    Hex only, because email clients do not resolve CSS variables. Each value is normalised
    to `#rrggbb` and an invalid one raises, since a palette is a product constant.
    """

    page: str
    card: str
    line: str
    text: str
    muted: str
    quote: str
    quote_text: str

    def __post_init__(self) -> None:
        """Normalise every colour once, so rendering never has to."""
        for name in ("page", "card", "line", "text", "muted", "quote", "quote_text"):
            object.__setattr__(self, name, _hex_or_raise("EmailPalette", name, getattr(self, name)))


DEFAULT_LIGHT: Final = EmailPalette(
    page="#f4f4f5",
    card="#ffffff",
    line="#e4e4e7",
    text="#18181b",
    muted="#71717a",
    quote="#f4f4f5",
    quote_text="#3f3f46",
)
"""The light palette a product gets when it names none."""

DEFAULT_DARK: Final = EmailPalette(
    page="#0f1012",
    card="#18191c",
    line="#2a2b31",
    text="#e7e7eb",
    muted="#9b9da7",
    quote="#232429",
    quote_text="#c9cad1",
)
"""The dark palette a product gets when it names none, applied by clients that honour dark mode."""


@dataclass(frozen=True, slots=True)
class EmailTheme:
    """A product's design tokens as the shell uses them, so its emails read like its app.

    With `scheme` "light", the default, `light` is inline on every element and `dark` is
    applied by the clients that read `prefers-color-scheme` or Outlook's `data-ogsc`. With
    "dark", for a product whose app is dark by default, `dark` and the dark accent are
    inline, so the message is dark in every client and in either system mode, and the same
    rules pin it against a client's own inversion; `light` is then unused. `on_accent_light`
    and `on_accent_dark` are the two candidates for text on a filled accent, and the one
    with more contrast wins. Radii are in pixels: the card, the button, and quotes and code.
    """

    light: EmailPalette = DEFAULT_LIGHT
    dark: EmailPalette = DEFAULT_DARK
    font_stack: str = FONT_STACK
    mono_stack: str = MONO_STACK
    on_accent_light: str = "#ffffff"
    on_accent_dark: str = "#111111"
    card_radius: int = 12
    button_radius: int = 8
    inline_radius: int = 4
    scheme: Literal["light", "dark"] = "light"

    def __post_init__(self) -> None:
        """Normalise the on-accent colours, refuse a font stack that could break out of a style, check the scheme."""
        if self.scheme not in SCHEMES:
            msg = f"EmailTheme.scheme must be one of {', '.join(SCHEMES)}, not {self.scheme!r}."
            raise ValueError(msg)
        for name in ("on_accent_light", "on_accent_dark"):
            object.__setattr__(self, name, _hex_or_raise("EmailTheme", name, getattr(self, name)))
        for name in ("font_stack", "mono_stack"):
            if any(character in getattr(self, name) for character in '"<>;{}'):
                msg = f"EmailTheme.{name} may not contain quotes, angle brackets, braces or semicolons."
                raise ValueError(msg)
        for name in ("card_radius", "button_radius", "inline_radius"):
            if not 0 <= getattr(self, name) <= 32:
                msg = f"EmailTheme.{name} must be between 0 and 32 pixels."
                raise ValueError(msg)

    def on_accent(self, accent: str) -> str:
        """Whichever on-accent colour reads better on `accent`."""
        light, dark = self.on_accent_light, self.on_accent_dark
        return light if _contrast(accent, light) >= _contrast(accent, dark) else dark


DEFAULT_THEME: Final = EmailTheme()
"""The theme a product gets when it names none."""


@dataclass(frozen=True, slots=True)
class EmailLink:
    """A labelled link, used inline in a paragraph and in the footer."""

    label: str
    url: str

    def __post_init__(self) -> None:
        """Refuse an unsafe scheme when the link is built rather than when it is mailed."""
        _safe_url(self.url)


@dataclass(frozen=True, slots=True)
class Strong:
    """Bold text inside a paragraph."""

    text: str


Inline = str | EmailLink | Strong
"""What a paragraph is made of: plain text, a link, or bold text."""


class Paragraph:
    """One paragraph of inline parts; `muted` renders it small and grey, for asides."""

    __slots__ = ("muted", "parts")

    def __init__(self, *parts: Inline, muted: bool = False) -> None:
        """Keep the parts in order."""
        self.parts: tuple[Inline, ...] = parts
        self.muted = muted


@dataclass(frozen=True, slots=True)
class Heading:
    """The message's title, rendered once at the top of the card."""

    text: str


@dataclass(frozen=True, slots=True)
class Button:
    """The call to action, in the brand accent.

    `show_url` adds the raw link under the button, for a message whose link must still work
    when a client blocks the button's styling or the reader wants to see where it goes.
    """

    label: str
    url: str
    show_url: bool = False

    def __post_init__(self) -> None:
        """Refuse an unsafe scheme when the button is built."""
        _safe_url(self.url)


@dataclass(frozen=True, slots=True)
class Quote:
    """Quoted text, such as a comment excerpt, with an accent rule on its left."""

    text: str


@dataclass(frozen=True, slots=True)
class Code:
    """A short code the reader types somewhere, set large in a monospaced face."""

    text: str


@dataclass(frozen=True, slots=True)
class ListItem:
    """One bullet: a line and an optional quoted detail under it."""

    text: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class BulletList:
    """A bulleted list of items."""

    items: tuple[ListItem, ...]


EmailBlock = Heading | Paragraph | Button | Quote | Code | BulletList
"""Every block a message body is built from."""


@dataclass(frozen=True, slots=True)
class EmailBrand:
    """Who a message comes from: the product's name, logo, accent, theme and footer.

    `logo_url` is an absolute URL to a PNG or JPEG, since clients drop SVG; empty shows the
    product name alone. `home_url` is where the header links. `footer_links` and
    `legal_line` close every message. An invalid `accent_color` raises, because it is a
    product's own constant; `with_accent` is the lenient path for a stored colour.
    `dark_accent_color` is the accent dark-mode clients show; empty uses `accent_color`.
    `theme` carries the product's palette, fonts and radii.
    """

    product_name: str = ""
    logo_url: str = ""
    accent_color: str = DEFAULT_ACCENT
    home_url: str = ""
    footer_links: tuple[EmailLink, ...] = ()
    legal_line: str = ""
    logo_size: int = 32
    dark_accent_color: str = ""
    theme: EmailTheme = DEFAULT_THEME
    _accent: str = field(default="", init=False, repr=False, compare=False)
    _dark_accent: str = field(default="", init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Validate the accent and the URLs once, so rendering never has to."""
        accent = normalise_hex(self.accent_color)
        if accent is None:
            msg = f"EmailBrand.accent_color must be a #rrggbb colour, not {self.accent_color!r}."
            raise ValueError(msg)
        object.__setattr__(self, "_accent", accent)
        dark = accent
        if self.dark_accent_color:
            dark = _hex_or_raise("EmailBrand", "dark_accent_color", self.dark_accent_color)
        object.__setattr__(self, "_dark_accent", dark)
        for url in (self.logo_url, self.home_url):
            if url:
                _safe_url(url)

    @property
    def accent(self) -> str:
        """The accent as a normalised `#rrggbb`."""
        return self._accent

    @property
    def dark_accent(self) -> str:
        """The accent dark-mode clients show, as a normalised `#rrggbb`."""
        return self._dark_accent

    @property
    def accent_foreground(self) -> str:
        """The theme's light or dark on-accent colour, whichever reads better on the accent."""
        return self.theme.on_accent(self._accent)

    @property
    def dark_accent_foreground(self) -> str:
        """The theme's light or dark on-accent colour, whichever reads better on the dark accent."""
        return self.theme.on_accent(self._dark_accent)

    @property
    def link_color(self) -> str:
        """The accent for links on the light card, darkened until it reaches 4.5:1 on that card."""
        color = self._accent
        for _ in range(10):
            if _contrast(color, self.theme.light.card) >= 4.5:
                break
            color = _mix(color, "#000000", 0.12)
        return color

    @property
    def dark_link_color(self) -> str:
        """The dark accent for links on the dark card, lightened until it reaches 4.5:1."""
        color = self._dark_accent
        for _ in range(10):
            if _contrast(color, self.theme.dark.card) >= 4.5:
                break
            color = _mix(color, "#ffffff", 0.15)
        return color

    def with_accent(self, color: str | None, dark: str | None = None) -> EmailBrand:
        """This brand with another accent, or unchanged when `color` is empty or not a colour.

        A new accent replaces the dark accent too: with `dark` when that is a colour,
        otherwise with the new accent itself, so a chosen colour shows in both schemes.
        """
        accent = normalise_hex(color)
        if accent is None or accent == self._accent:
            return self
        return replace(self, accent_color=accent, dark_accent_color=normalise_hex(dark) or "")


@dataclass(frozen=True, slots=True)
class _Ink:
    """The colours the inline styles carry: the base palette, the accent, text on it and links."""

    palette: EmailPalette
    accent: str
    on_accent: str
    link: str


def _ink(brand: EmailBrand) -> _Ink:
    """The inline colours for the theme's scheme, so a client that drops `<style>` still shows it."""
    if brand.theme.scheme == "dark":
        return _Ink(brand.theme.dark, brand.dark_accent, brand.dark_accent_foreground, brand.dark_link_color)
    return _Ink(brand.theme.light, brand.accent, brand.accent_foreground, brand.link_color)


@dataclass(frozen=True, slots=True)
class RenderedEmail:
    """Both parts of one message, rendered from the same blocks."""

    html: str
    text: str


def render_email(
    brand: EmailBrand,
    *,
    subject: str,
    blocks: Sequence[EmailBlock],
    preheader: str = "",
    footer_note: Paragraph | None = None,
    footer_links: Sequence[EmailLink] = (),
) -> RenderedEmail:
    """Render one message through the branded shell, in HTML and plain text.

    `preheader` is the hidden line inbox lists show beside the subject. `footer_note` says
    why the reader got the message, such as which setting turns it off, and `footer_links`
    come before the brand's own links, so a message can lead with its own settings link.
    """
    links = (*footer_links, *brand.footer_links)
    return RenderedEmail(
        html=_render_html(brand, subject=subject, blocks=blocks, preheader=preheader, note=footer_note, links=links),
        text=_render_text(brand, blocks=blocks, note=footer_note, links=links),
    )


def _text_style(
    brand: EmailBrand, size: int, line: int, color: str, *, weight: int = 400, margin: str = "0 0 16px"
) -> str:
    """The inline style every text element carries, so a client that drops `<style>` still renders it."""
    return (
        f"margin:{margin};font-family:{brand.theme.font_stack};font-size:{size}px;line-height:{line}px;"
        f"font-weight:{weight};color:{color};"
    )


def _dark_first(brand: EmailBrand) -> bool:
    """Whether the brand's theme draws its dark palette inline."""
    return brand.theme.scheme == "dark"


def _keep_class(brand: EmailBrand) -> str:
    """The class suffix that keeps an accent element on-brand under the Gmail wrappers, if any."""
    return " wp-gmail-keep" if _dark_first(brand) else ""


def _link_html(brand: EmailBrand, url: str, label: str) -> str:
    """One accent link, already escaped, kept on-brand under the Gmail wrappers in a dark-first theme."""
    return (
        f'<a class="wp-link{_keep_class(brand)}" href="{url}" target="_blank" '
        f'style="color:{_ink(brand).link};text-decoration:underline;">{label}</a>'
    )


def _ruled_html(brand: EmailBrand, text: str, *, margin: str, padding: str, font: str) -> str:
    """A dark-first quote surface, its accent rule drawn as a narrow cell of its own on the left.

    Under the Gmail wrappers the rule needs `wp-gmail-keep` to stay on-brand while the quote
    fill needs the wrappers' plain double inversion, so a dark-first theme draws the rule as
    a separate narrow cell that carries the class and leaves the quote cell without it.
    """
    ink = _ink(brand)
    radius = brand.theme.inline_radius
    base = ink.palette
    return (
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:{margin};">'
        f'<tr><td class="wp-rule-fill wp-gmail-keep" width="3" bgcolor="{ink.accent}" '
        f'style="width:3px;background-color:{ink.accent};border-radius:{radius}px 0 0 {radius}px;'
        'font-size:0;line-height:0;">&nbsp;</td>'
        f'<td class="wp-quote" style="background-color:{base.quote};padding:{padding};'
        f'border-radius:0 {radius}px {radius}px 0;{font}color:{base.quote_text};">{text}</td></tr></table>'
    )


def _inline_html(brand: EmailBrand, parts: Sequence[Inline]) -> str:
    """One paragraph's parts as escaped HTML."""
    out: list[str] = []
    for part in parts:
        if isinstance(part, EmailLink):
            out.append(_link_html(brand, _e(part.url), _e(part.label)))
        elif isinstance(part, Strong):
            out.append(f'<strong style="font-weight:600;">{_e(part.text)}</strong>')
        else:
            out.append(_e(part))
    return "".join(out)


def _block_html(brand: EmailBrand, block: EmailBlock) -> str:
    """One block as table-safe HTML with inline styles."""
    theme = brand.theme
    ink = _ink(brand)
    base = ink.palette
    if isinstance(block, Heading):
        style = _text_style(brand, 20, 28, base.text, weight=600)
        return f'<h1 class="wp-text" style="{style}">{_e(block.text)}</h1>\n'
    if isinstance(block, Paragraph):
        if block.muted:
            style = _text_style(brand, 13, 20, base.muted)
            return f'<p class="wp-muted" style="{style}">{_inline_html(brand, block.parts)}</p>\n'
        style = _text_style(brand, 15, 24, base.text)
        return f'<p class="wp-text" style="{style}">{_inline_html(brand, block.parts)}</p>\n'
    if isinstance(block, Button):
        url = _e(block.url)
        radius = theme.button_radius
        keep = 'class="wp-gmail-keep" ' if _dark_first(brand) else ""
        markup = (
            f'<table {keep}role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 24px;">'
            f'<tr><td class="wp-button" align="center" bgcolor="{ink.accent}" '
            f'style="border-radius:{radius}px;background-color:{ink.accent};">'
            f'<a class="wp-button-text" href="{url}" target="_blank" style="display:inline-block;padding:12px 22px;'
            f"font-family:{theme.font_stack};font-size:15px;line-height:20px;font-weight:600;"
            f'color:{ink.on_accent};text-decoration:none;border-radius:{radius}px;">{_e(block.label)}</a>'
            "</td></tr></table>\n"
        )
        if block.show_url:
            style = _text_style(brand, 13, 20, base.muted, margin="-12px 0 24px")
            markup += (
                f'<p class="wp-muted" style="{style}word-break:break-all;">Or open this link: '
                f"{_link_html(brand, url, url)}</p>\n"
            )
        return markup
    if isinstance(block, Quote):
        if _dark_first(brand):
            font = f"font-family:{theme.font_stack};font-size:14px;line-height:22px;"
            return _ruled_html(brand, _e(block.text), margin="0 0 16px", padding="12px 16px", font=font) + "\n"
        return (
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="margin:0 0 16px;"><tr>'
            f'<td class="wp-quote wp-rule" style="border-left:3px solid {ink.accent};background-color:{base.quote};'
            f"padding:12px 16px;border-radius:{theme.inline_radius}px;font-family:{theme.font_stack};"
            f'font-size:14px;line-height:22px;color:{base.quote_text};">{_e(block.text)}</td></tr></table>\n'
        )
    if isinstance(block, Code):
        return (
            '<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 16px;"><tr>'
            f'<td class="wp-quote" style="background-color:{base.quote};padding:14px 20px;'
            f"border-radius:{theme.button_radius}px;font-family:{theme.mono_stack};font-size:28px;line-height:34px;"
            f'font-weight:600;letter-spacing:6px;color:{base.text};">{_e(block.text)}</td></tr></table>\n'
        )
    items: list[str] = []
    for item in block.items:
        detail = ""
        if item.detail and _dark_first(brand):
            font = "font-size:14px;line-height:20px;"
            detail = _ruled_html(brand, _e(item.detail), margin="6px 0 0", padding="8px 12px", font=font)
        elif item.detail:
            detail = (
                f'<div class="wp-quote wp-rule" style="margin:6px 0 0;padding:8px 12px;'
                f"border-left:3px solid {ink.accent};background-color:{base.quote};"
                f"border-radius:{theme.inline_radius}px;font-size:14px;line-height:20px;"
                f'color:{base.quote_text};">{_e(item.detail)}</div>'
            )
        style = _text_style(brand, 15, 22, base.text, margin="0 0 8px")
        items.append(f'<li class="wp-text" style="{style}">{_e(item.text)}{detail}</li>')
    return f'<ul style="margin:0 0 16px;padding:0 0 0 20px;">{"".join(items)}</ul>\n'


def _color_schemes(brand: EmailBrand) -> str:
    """The `color-scheme` value, naming the scheme drawn inline first."""
    return "dark light" if brand.theme.scheme == "dark" else "light dark"


def _fill(brand: EmailBrand, color: str) -> str:
    """A surface's fill as inline style, repeated as a one-colour gradient for a dark-first theme.

    The Gmail apps invert background colours in dark mode, turning a dark message white, but
    leave background images alone, so the gradient keeps a dark-first surface dark there.
    """
    style = f"background-color:{color};"
    if _dark_first(brand):
        style += f"background-image:linear-gradient({color},{color});"
    return style


def _gmail_blend(brand: EmailBrand, content: str) -> str:
    """`content` inside the Gmail blend-mode wrappers for a dark-first theme, otherwise unchanged.

    The wrappers are black only under Gmail's `u + .body` selector. When a Gmail app inverts
    them to white and the light text to dark, the difference layer turns the text light
    again and the screen layer lays it over the surface's gradient; where Gmail inverts
    nothing, both layers leave the colours as drawn. The content must hold no image and no
    gradient fill, since the difference layer would invert those, so the wrappers sit inside
    each gradient surface and the surfaces nested in them keep plain colour fills.
    """
    if not _dark_first(brand):
        return content
    return f'<div class="wp-gmail-screen"><div class="wp-gmail-difference">{content}</div></div>'


def _gmail_rules(brand: EmailBrand) -> str:
    """The Gmail-only blend-mode rules a dark-first theme needs, or nothing for a light one.

    `wp-gmail-keep` marks an accent element inside the wrappers. A Gmail app's inversion
    and the wrapper's difference layer cancel for greys but turn a saturated accent into its
    complement, so the extra difference layer undoes the wrapper's flip and leaves the accent
    as Gmail's own inversion of it, still on-brand. Where Gmail inverts nothing the wrappers
    are black and every layer leaves the colours as drawn.
    """
    if not _dark_first(brand):
        return ""
    return (
        "u + .body .wp-gmail-screen{background:#000000;mix-blend-mode:screen;}\n"
        "u + .body .wp-gmail-difference{background:#000000;mix-blend-mode:difference;}\n"
        "u + .body .wp-gmail-keep{mix-blend-mode:difference;}\n"
    )


def _style_block(brand: EmailBrand) -> str:
    """The head styles: dark mode for the clients that honour it, and a narrow-screen padding.

    The dark rules are also what a dark-first theme draws inline, so there they only pin the
    message against a client that would otherwise remap its colours.
    """
    dark = brand.theme.dark
    rules = [
        f".wp-bg{{background-color:{dark.page} !important;}}",
        f".wp-card{{background-color:{dark.card} !important;border-color:{dark.line} !important;}}",
        f".wp-text{{color:{dark.text} !important;}}",
        f".wp-muted{{color:{dark.muted} !important;}}",
        f".wp-link{{color:{brand.dark_link_color} !important;}}",
        f".wp-quote{{background-color:{dark.quote} !important;color:{dark.quote_text} !important;}}",
        (
            f".wp-rule-fill{{background-color:{brand.dark_accent} !important;}}"
            if _dark_first(brand)
            else f".wp-rule{{border-left-color:{brand.dark_accent} !important;}}"
        ),
        f".wp-button{{background-color:{brand.dark_accent} !important;}}",
        f".wp-button-text{{color:{brand.dark_accent_foreground} !important;}}",
    ]
    if _dark_first(brand):
        rules.append(f".wp-line{{background-color:{dark.line} !important;}}")
    outlook = "\n".join(f"[data-{flag}] {rule}" for flag in ("ogsc", "ogsb") for rule in rules)
    schemes = _color_schemes(brand)
    return (
        "<style>\n"
        f":root{{color-scheme:{schemes};supported-color-schemes:{schemes};}}\n"
        "body{margin:0;padding:0;}\n"
        "@media (max-width:620px){.wp-container{width:100% !important;}.wp-pad{padding:24px 20px !important;}}\n"
        f"@media (prefers-color-scheme:dark){{{''.join(rules)}}}\n"
        f"{outlook}\n"
        f"{_gmail_rules(brand)}"
        "</style>"
    )


def _header_html(brand: EmailBrand) -> str:
    """The logo and product name row, or nothing when the brand has neither."""
    if not brand.product_name and not brand.logo_url:
        return ""
    cells: list[str] = []
    size = brand.logo_size
    if brand.logo_url:
        image = (
            f'<img src="{_e(brand.logo_url)}" width="{size}" height="{size}" alt="" '
            f'style="display:block;border:0;outline:none;text-decoration:none;width:{size}px;height:{size}px;">'
        )
        if brand.home_url:
            image = f'<a href="{_e(brand.home_url)}" target="_blank" style="text-decoration:none;">{image}</a>'
        cells.append(f'<td style="padding:0 10px 0 0;vertical-align:middle;">{image}</td>')
    if brand.product_name:
        name = _e(brand.product_name)
        if brand.home_url:
            name = (
                f'<a class="wp-text" href="{_e(brand.home_url)}" target="_blank" '
                f'style="color:{_ink(brand).palette.text};text-decoration:none;">{name}</a>'
            )
        style = _text_style(brand, 17, 24, _ink(brand).palette.text, weight=600, margin="0")
        cells.append(f'<td class="wp-text" style="vertical-align:middle;{style}">{_gmail_blend(brand, name)}</td>')
    return (
        '<tr><td style="padding:0 4px 20px;">'
        '<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>'
        f"{''.join(cells)}</tr></table></td></tr>\n"
    )


def _footer_html(brand: EmailBrand, note: Paragraph | None, links: Sequence[EmailLink]) -> str:
    """The footer: why the reader got this, the links, and the product and legal line."""
    ink = _ink(brand)
    muted = _text_style(brand, 12, 18, ink.palette.muted, margin="0 0 8px")
    rows: list[str] = []
    if note is not None:
        rows.append(f'<p class="wp-muted" style="{muted}">{_inline_html(brand, note.parts)}</p>')
    if links:
        joined = " &nbsp;&middot;&nbsp; ".join(_link_html(brand, _e(link.url), _e(link.label)) for link in links)
        rows.append(f'<p class="wp-muted" style="{muted}">{joined}</p>')
    signature = " &nbsp;&middot;&nbsp; ".join(_e(part) for part in (brand.product_name, brand.legal_line) if part)
    if signature:
        rows.append(f'<p class="wp-muted" style="{muted}">{signature}</p>')
    if not rows:
        return ""
    return f'<tr><td style="padding:20px 4px 0;">{_gmail_blend(brand, "".join(rows))}</td></tr>\n'


def _card_html(brand: EmailBrand, content: str) -> str:
    """The card row around `content`, its 1px line drawn as an outer fill in a dark-first theme.

    A border colour is inverted by the Gmail apps and sits outside the blend wrappers, so a
    dark-first card draws its line as a gradient-filled outer cell with 1px of padding,
    which Gmail leaves dark, instead of a border.
    """
    base = _ink(brand).palette
    radius = brand.theme.card_radius
    if not _dark_first(brand):
        return (
            f'<tr><td class="wp-card wp-pad" bgcolor="{base.card}" style="{_fill(brand, base.card)}'
            f'border:1px solid {base.line};border-radius:{radius}px;padding:32px;">\n'
            f"{content}"
            "</td></tr>\n"
        )
    return (
        f'<tr><td class="wp-line" bgcolor="{base.line}" style="{_fill(brand, base.line)}'
        f'border-radius:{radius}px;padding:1px;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">'
        f'<tr><td class="wp-card wp-pad" bgcolor="{base.card}" style="{_fill(brand, base.card)}'
        f'border-radius:{max(radius - 1, 0)}px;padding:32px;">\n'
        f"{content}"
        "</td></tr></table></td></tr>\n"
    )


def _render_html(
    brand: EmailBrand,
    *,
    subject: str,
    blocks: Sequence[EmailBlock],
    preheader: str,
    note: Paragraph | None,
    links: Sequence[EmailLink],
) -> str:
    """The whole HTML document."""
    hidden = ""
    if preheader:
        hidden = (
            '<div style="display:none;max-height:0;max-width:0;overflow:hidden;mso-hide:all;'
            f'font-size:1px;line-height:1px;opacity:0;color:transparent;">{_e(preheader)}'
            f"{'&#847;&zwnj;&nbsp;' * 30}</div>\n"
        )
    body = "".join(_block_html(brand, block) for block in blocks)
    base = _ink(brand).palette
    page = base.page
    schemes = _color_schemes(brand)
    body_class = "wp-bg body" if _dark_first(brand) else "wp-bg"
    return (
        "<!doctype html>\n"
        '<html lang="en" xmlns="http://www.w3.org/1999/xhtml">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="x-apple-disable-message-reformatting">\n'
        f'<meta name="color-scheme" content="{schemes}">\n'
        f'<meta name="supported-color-schemes" content="{schemes}">\n'
        f"<title>{_e(subject)}</title>\n"
        f"{_style_block(brand)}\n"
        "</head>\n"
        f'<body class="{body_class}" bgcolor="{page}" style="margin:0;padding:0;{_fill(brand, page)}">\n'
        f"{hidden}"
        f'<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" class="wp-bg" '
        f'bgcolor="{page}" style="{_fill(brand, page)}">\n'
        '<tr><td align="center" style="padding:32px 16px;">\n'
        '<table role="presentation" class="wp-container" width="560" cellpadding="0" cellspacing="0" border="0" '
        'style="width:560px;max-width:560px;">\n'
        f"{_header_html(brand)}"
        f"{_card_html(brand, _gmail_blend(brand, body))}"
        f"{_footer_html(brand, note, links)}"
        "</table>\n"
        "</td></tr>\n"
        "</table>\n"
        "</body>\n"
        "</html>\n"
    )


def _inline_text(parts: Sequence[Inline]) -> str:
    """One paragraph's parts as plain text, a link reading as its label then its URL."""
    out: list[str] = []
    for part in parts:
        if isinstance(part, EmailLink):
            out.append(part.url if part.label == part.url else f"{part.label} ({part.url})")
        elif isinstance(part, Strong):
            out.append(part.text)
        else:
            out.append(part)
    return "".join(out)


def _block_text(block: EmailBlock) -> str:
    """One block as plain text.

    A button's URL sits alone on its own line, so a reader can copy it and a test can find
    it by the line it starts.
    """
    if isinstance(block, Heading):
        return block.text
    if isinstance(block, Paragraph):
        return _inline_text(block.parts)
    if isinstance(block, Button):
        return f"{block.label}:\n{block.url}"
    if isinstance(block, Quote):
        return "\n".join(f"> {line}" for line in block.text.splitlines() or [""])
    if isinstance(block, Code):
        return f"    {block.text}"
    lines: list[str] = []
    for item in block.items:
        lines.append(f"- {item.text}")
        if item.detail:
            lines.append(f"  > {item.detail}")
    return "\n".join(lines)


def _render_text(
    brand: EmailBrand,
    *,
    blocks: Sequence[EmailBlock],
    note: Paragraph | None,
    links: Sequence[EmailLink],
) -> str:
    """The plain-text alternative: the same blocks, then the footer under a rule."""
    sections = [_block_text(block) for block in blocks]
    footer: list[str] = []
    if note is not None:
        footer.append(_inline_text(note.parts))
    footer.extend(f"{link.label}: {link.url}" for link in links)
    signature = ", ".join(part for part in (brand.product_name, brand.legal_line) if part)
    if signature:
        footer.append(signature)
    text = "\n\n".join(section for section in sections if section)
    if footer:
        text += "\n\n--\n" + "\n".join(footer)
    return text + "\n"
