from html.parser import HTMLParser


class _HiddenFields(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "input":
            return
        data = {key.lower(): (value or "") for key, value in attrs}
        if data.get("type", "").lower() != "hidden":
            return
        name = data.get("name", "")
        if name and "\r" not in name and "\n" not in name:
            self.fields[name] = data.get("value", "")


def hidden_inputs(html: str) -> dict:
    parser = _HiddenFields()
    parser.feed(html or "")
    parser.close()
    return parser.fields


def has_password_field(html: str) -> bool:
    text = (html or "").lower()
    return 'type="password"' in text or "type='password'" in text
