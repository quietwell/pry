"""Tests for pry.mitm.redact: default redaction, reveal categories, flow shape."""

from __future__ import annotations

import copy
import hashlib
import json
import re

import pytest

from pry.mitm.redact import (
    REVEAL_CATEGORIES,
    SENSITIVE_HEADERS,
    normalize_reveal,
    placeholder,
    redact_body,
    redact_flow,
    redact_headers,
    redact_url,
)

JSON = "application/json"
FORM = "application/x-www-form-urlencoded"
PLACEHOLDER_RE = re.compile(r"^\[redacted len=\d+ sha=[0-9a-f]{8}\]$")
ZERO_COUNTS = {"headers": 0, "cookies": 0, "query": 0, "body": 0}


def _sha8(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:8]


# --- placeholder -----------------------------------------------------------


def test_placeholder_known_value():
    assert placeholder("abc") == "[redacted len=3 sha=ba7816bf]"


def test_placeholder_empty_value():
    assert placeholder("") == "[redacted len=0 sha=e3b0c442]"


def test_placeholder_length_counts_utf8_bytes():
    value = "héllo"  # 6 bytes in UTF-8
    assert placeholder(value) == f"[redacted len=6 sha={_sha8(value.encode('utf-8'))}]"


@pytest.mark.parametrize("value", ["secret", "", "☃", "a" * 1000, b"raw-bytes"])
def test_placeholder_format(value):
    assert PLACEHOLDER_RE.match(placeholder(value))


def test_placeholder_bytes_and_str_agree():
    assert placeholder(b"abc") == placeholder("abc")


def test_placeholder_stable_for_same_value_and_distinct_otherwise():
    assert placeholder("tok-1") == placeholder("tok-1")
    assert placeholder("tok-1") != placeholder("tok-2")


# --- normalize_reveal -------------------------------------------------------


@pytest.mark.parametrize(
    "reveal, expected",
    [
        (None, frozenset()),
        ("", frozenset()),
        ("   ", frozenset()),
        ([], frozenset()),
        (frozenset(), frozenset()),
        ("headers,cookies", frozenset({"headers", "cookies"})),
        (" Headers , QUERY ", frozenset({"headers", "query"})),
        (["body"], frozenset({"body"})),
        (("query", "query"), frozenset({"query"})),
        ({"cookies"}, frozenset({"cookies"})),
        (["ALL"], frozenset(REVEAL_CATEGORIES)),
        ("all", frozenset(REVEAL_CATEGORIES)),
        ("headers,all", frozenset(REVEAL_CATEGORIES)),
    ],
)
def test_normalize_reveal_accepts(reveal, expected):
    assert normalize_reveal(reveal) == expected


@pytest.mark.parametrize("reveal", ["bogus", "headers,nope", ["Cookie-Jar"], ["all", "xyz"]])
def test_normalize_reveal_unknown_category_raises(reveal):
    with pytest.raises(ValueError, match="unknown reveal category"):
        normalize_reveal(reveal)


def test_normalize_reveal_error_names_the_category():
    with pytest.raises(ValueError, match=r"unknown reveal category 'bogus'"):
        normalize_reveal("bogus")


@pytest.mark.parametrize("reveal", ["headers", "all", ["query"], "cookies,body"])
def test_normalize_reveal_disallowed_raises(reveal):
    with pytest.raises(PermissionError, match="reveal disabled by mitm.allow_reveal"):
        normalize_reveal(reveal, allow_reveal=False)


@pytest.mark.parametrize("reveal", [None, "", [], ()])
def test_normalize_reveal_disallowed_but_empty_is_ok(reveal):
    assert normalize_reveal(reveal, allow_reveal=False) == frozenset()


def test_normalize_reveal_validates_before_permission():
    with pytest.raises(ValueError, match="unknown reveal category"):
        normalize_reveal("bogus", allow_reveal=False)


# --- headers ----------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(SENSITIVE_HEADERS))
def test_every_default_sensitive_header_is_redacted(name):
    value = "v-" + name
    assert redact_headers([(name, value)]) == [[name, placeholder(value)]]


@pytest.mark.parametrize(
    "name", ["AUTHORIZATION", "Set-Cookie", "X-Csrf-Token", "Proxy-Authorization", "X-API-KEY"]
)
def test_default_sensitive_header_match_is_case_insensitive(name):
    assert redact_headers([(name, "zzz")]) == [[name, placeholder("zzz")]]


@pytest.mark.parametrize(
    "name",
    [
        "X-Session-Id",
        "My-Api-Key",
        "X-Token-Foo",
        "x_api_key",
        "APIKEY-Value",
        "X-Secret",
        "Password-Hint",
    ],
)
def test_header_name_regex_marks_sensitive(name):
    assert redact_headers([(name, "hunter2")]) == [[name, placeholder("hunter2")]]


@pytest.mark.parametrize(
    "name", ["Content-Type", "Accept", "User-Agent", "Host", "X-Request-Id", "Location"]
)
def test_non_sensitive_headers_untouched(name):
    assert redact_headers([(name, "some value")]) == [[name, "some value"]]


def test_headers_keep_order_duplicates_and_casing():
    headers = [
        ("Accept", "text/html"),
        ("Cookie", "a=1"),
        ("x-trace", "t"),
        ("cookie", "b=2"),
        ("Authorization", "Bearer abc"),
        ("Accept", "*/*"),
    ]
    assert redact_headers(headers) == [
        ["Accept", "text/html"],
        ["Cookie", placeholder("a=1")],
        ["x-trace", "t"],
        ["cookie", placeholder("b=2")],
        ["Authorization", placeholder("Bearer abc")],
        ["Accept", "*/*"],
    ]


def test_headers_dict_input():
    assert redact_headers({"Accept": "*/*", "X-Api-Key": "k"}) == [
        ["Accept", "*/*"],
        ["X-Api-Key", placeholder("k")],
    ]


def test_headers_input_not_mutated():
    headers = [("Cookie", "a=1"), ("Accept", "x")]
    snapshot = copy.deepcopy(headers)
    redact_headers(headers)
    assert headers == snapshot


@pytest.mark.parametrize(
    "reveal, cookie_shown, other_shown",
    [
        (frozenset(), False, False),
        ("cookies", True, False),
        ("headers", False, True),
        ("cookies,headers", True, True),
        ("all", True, True),
    ],
)
def test_cookie_and_header_categories_are_independent(reveal, cookie_shown, other_shown):
    headers = [
        ("Cookie", "sid=1"),
        ("Set-Cookie", "sid=2; Path=/"),
        ("Authorization", "Bearer t"),
        ("X-Api-Key", "k"),
        ("X-Session-Id", "s"),
    ]
    out = redact_headers(headers, reveal)
    assert out[0] == ["Cookie", "sid=1" if cookie_shown else placeholder("sid=1")]
    assert out[1] == [
        "Set-Cookie",
        "sid=2; Path=/" if cookie_shown else placeholder("sid=2; Path=/"),
    ]
    assert out[2] == ["Authorization", "Bearer t" if other_shown else placeholder("Bearer t")]
    assert out[3] == ["X-Api-Key", "k" if other_shown else placeholder("k")]
    assert out[4] == ["X-Session-Id", "s" if other_shown else placeholder("s")]


def test_malformed_header_entries_are_replaced_not_crashed():
    out = redact_headers([("Accept", "x"), "Cookie: sid=1", ("only-one",)])
    assert out[0] == ["Accept", "x"]
    assert out[1][0] == "<malformed>"
    assert out[2][0] == "<malformed>"
    dumped = json.dumps(out)
    assert "sid=1" not in dumped
    assert "only-one" not in dumped


def test_headers_none_and_empty():
    assert redact_headers(None) == []
    assert redact_headers([]) == []


# --- url / query ------------------------------------------------------------


def test_url_without_query_unchanged():
    assert redact_url("https://h/a/b") == "https://h/a/b"
    assert redact_url("https://h/a?") == "https://h/a?"


def test_query_token_redacted_other_params_kept():
    assert redact_url("https://h/p?token=abc&x=1") == (
        f"https://h/p?token={placeholder('abc')}&x=1"
    )


def test_query_access_token_and_api_key_case_insensitive():
    assert redact_url("https://h/p?access_token=t1") == (
        f"https://h/p?access_token={placeholder('t1')}"
    )
    assert redact_url("https://h/p?API_KEY=zzz&a=b") == (
        f"https://h/p?API_KEY={placeholder('zzz')}&a=b"
    )


@pytest.mark.parametrize(
    "key",
    ["password", "Passwd", "client_secret", "apikey", "api-key", "Authorization", "user_credential", "x-token"],
)
def test_query_sensitive_key_patterns(key):
    assert redact_url(f"https://h/p?{key}=v1&ok=2") == (
        f"https://h/p?{key}={placeholder('v1')}&ok=2"
    )


def test_query_repeated_sensitive_keys_each_redacted():
    assert redact_url("https://h/p?token=a&token=b&token=a") == (
        f"https://h/p?token={placeholder('a')}&token={placeholder('b')}"
        f"&token={placeholder('a')}"
    )


def test_query_key_without_equals_left_alone():
    assert redact_url("https://h/p?token&x=1") == "https://h/p?token&x=1"
    assert redact_url("https://h/p?x=1&token") == "https://h/p?x=1&token"


def test_query_untouched_params_preserved_byte_for_byte():
    url = "https://h/p?q=%E2%9C%93+ok&name=a%2Fb%3Dc&token=abc%20d&z=%zz"
    assert redact_url(url) == (
        f"https://h/p?q=%E2%9C%93+ok&name=a%2Fb%3Dc&token={placeholder('abc d')}&z=%zz"
    )


def test_query_percent_encoded_sensitive_key_matches():
    assert redact_url("https://h/p?acc%65ss_token=x") == (
        f"https://h/p?acc%65ss_token={placeholder('x')}"
    )


def test_fragment_kept_verbatim():
    url = "https://h/p?token=abc#frag&token=zzz%20x"
    assert redact_url(url) == f"https://h/p?token={placeholder('abc')}#frag&token=zzz%20x"


def test_fragment_is_not_treated_as_query():
    assert redact_url("https://h/p#token=abc") == "https://h/p#token=abc"


def test_query_reveal_returns_url_verbatim():
    url = "https://h/p?token=abc&x=%20"
    assert redact_url(url, reveal="query") == url
    assert redact_url(url, reveal=["all"]) == url


def test_query_not_revealed_by_other_categories():
    assert redact_url("https://h/p?token=abc", reveal="headers,cookies,body") == (
        f"https://h/p?token={placeholder('abc')}"
    )


def test_url_none_is_empty():
    assert redact_url(None) == ""


# --- body: JSON -------------------------------------------------------------


def test_json_nested_dict_sensitive_value_replaced():
    body = json.dumps({"user": {"name": "bob", "auth": {"token": "t1"}}})
    expected = {"user": {"name": "bob", "auth": {"token": placeholder(json.dumps("t1"))}}}
    out = redact_body(body, JSON)
    assert out == json.dumps(expected, separators=(",", ":"))


def test_json_list_of_dicts_at_any_depth():
    body = '[{"password":"p1"},{"ok":1},{"nested":[{"apiKey":"k"}]}]'
    assert json.loads(redact_body(body, JSON)) == [
        {"password": placeholder(json.dumps("p1"))},
        {"ok": 1},
        {"nested": [{"apiKey": placeholder(json.dumps("k"))}]},
    ]


@pytest.mark.parametrize("value", [12345, 1.5, None, True, [1, "two"], {"a": {"b": None}}])
def test_json_non_string_values_under_sensitive_keys(value):
    body = json.dumps({"token": value, "keep": 1})
    assert json.loads(redact_body(body, JSON)) == {
        "token": placeholder(json.dumps(value)),
        "keep": 1,
    }


def test_json_authorization_key():
    out = json.loads(redact_body('{"authorization":"Bearer x","id":7}', JSON))
    assert out == {"authorization": placeholder(json.dumps("Bearer x")), "id": 7}


def test_json_non_sensitive_content_reserialized_compactly():
    body = '{ "name" : "x", "count": 3, "nested": {"ok": [1, "two", null, false]} }'
    assert redact_body(body, JSON) == (
        '{"name":"x","count":3,"nested":{"ok":[1,"two",null,false]}}'
    )


def test_json_unicode_survives_round_trip():
    out = redact_body('{"name":"café","token":"t"}'.encode(), JSON)
    assert json.loads(out) == {"name": "café", "token": placeholder(json.dumps("t"))}


@pytest.mark.parametrize(
    "ctype",
    [
        "application/json; charset=utf-8",
        "Application/JSON",
        "application/problem+json",
        "text/json; charset=UTF-8",
    ],
)
def test_json_content_type_variants(ctype):
    out = json.loads(redact_body('{"secret":"s"}', ctype))
    assert out == {"secret": placeholder(json.dumps("s"))}


def test_invalid_json_with_json_content_type_is_whole_body_placeholder():
    body = '{"password": "hunter2",'
    out = redact_body(body, JSON)
    assert out == placeholder(body)
    assert "hunter2" not in out


def test_invalid_json_bytes_is_whole_body_placeholder():
    body = '{"password": "hunter2",'
    assert redact_body(body.encode("utf-8"), "application/json; charset=utf-8") == placeholder(
        body
    )


def test_json_too_deep_fails_closed():
    deep = ("[" * 5000 + "]" * 5000).encode()
    assert redact_body(deep, JSON).startswith("[redacted len=")


def test_json_body_revealed_is_verbatim():
    body = '{"token":"abc", "x" : 1}'
    assert redact_body(body, JSON, reveal="body") == body
    assert redact_body(body.encode(), JSON, reveal=["ALL"]) == body


def test_json_invalid_revealed_is_verbatim():
    body = '{"token": "abc",'
    assert redact_body(body, JSON, reveal="body") == body


# --- body: form-urlencoded --------------------------------------------------


def test_urlencoded_body_redacted():
    body = "user=bob&password=p%40ss&token=t+1&flag&x=%E2%9C%93"
    assert redact_body(body, FORM) == (
        f"user=bob&password={placeholder('p@ss')}&token={placeholder('t 1')}"
        "&flag&x=%E2%9C%93"
    )


def test_urlencoded_content_type_with_charset():
    body = "a=1&api_key=k"
    assert redact_body(body, "application/x-www-form-urlencoded; charset=UTF-8") == (
        f"a=1&api_key={placeholder('k')}"
    )


def test_urlencoded_unparseable_body_is_whole_body_placeholder():
    body = "x=1&y\x01=2&token=abc"
    assert redact_body(body, FORM) == placeholder(body)


def test_urlencoded_body_revealed_is_verbatim():
    body = "token=abc&x=1"
    assert redact_body(body, FORM, reveal="body") == body


# --- body: other content / empty / binary -----------------------------------


@pytest.mark.parametrize("ctype", ["text/plain", "text/html", "application/xml", "", "image/png"])
def test_non_structured_content_unchanged(ctype):
    body = 'password=hunter2&token={"token":"x"}'
    assert redact_body(body, ctype) == body


@pytest.mark.parametrize("body", [None, b"", ""])
def test_empty_body_returns_empty_text(body):
    assert redact_body(body, JSON) == ""


def test_non_string_body_is_stringified():
    assert redact_body(12345, "text/plain") == "12345"


def test_bytes_body_decoded_as_utf8_for_text():
    assert redact_body("café au lait".encode(), "text/plain") == "café au lait"


def test_binary_with_nul_replaced_regardless_of_reveal_and_type():
    raw = b"\x00\x01\x02\x03PNG..."
    expected = f"[binary {len(raw)} bytes sha={_sha8(raw)}]"
    assert redact_body(raw, "application/octet-stream") == expected
    assert redact_body(raw, "application/octet-stream", reveal="body") == expected
    assert redact_body(raw, JSON, reveal="body") == expected


def test_binary_high_bytes_detected():
    raw = bytes(range(128, 256)) * 4
    out = redact_body(raw, "image/png")
    assert out == f"[binary {len(raw)} bytes sha={_sha8(raw)}]"


def test_text_with_some_whitespace_controls_is_not_binary():
    body = "line1\r\nline2\tend\n"
    assert redact_body(body, "text/plain") == body
    assert redact_body(body.encode(), "text/plain") == body


@pytest.mark.parametrize(
    "bad, binary",
    [
        (30, False),  # exactly 30% non-printable is still text
        (31, True),  # more than 30% is binary
    ],
)
def test_binary_threshold(bad, binary):
    text = "a" * (100 - bad) + "\x01" * bad
    out = redact_body(text, "text/plain")
    if binary:
        assert out.startswith("[binary ")
    else:
        assert out == text


# --- flow -------------------------------------------------------------------


def _flow(**overrides):
    base = {
        "id": 1,
        "session_id": "s-1",
        "seq": 3,
        "ts": 1700000000.5,
        "client_ip": "10.0.0.2",
        "scheme": "https",
        "host": "api.example.com",
        "port": 443,
        "method": "POST",
        "path": "/v1/items?api_key=AKIA&page=2",
        "url": "https://api.example.com/v1/items?api_key=AKIA&page=2",
        "status_code": 200,
        "req_headers": [
            ["Host", "api.example.com"],
            ["Authorization", "Bearer abc"],
            ["Cookie", "sid=1"],
            ["Content-Type", "application/json"],
        ],
        "resp_headers": [
            ["Set-Cookie", "sid=2; HttpOnly"],
            ["Content-Type", "application/json; charset=utf-8"],
        ],
        "req_body": b'{"password":"pw","name":"n"}',
        "resp_body": b'{"token":"tk","ok":true}',
        "req_content_type": "application/json",
        "resp_content_type": "application/json; charset=utf-8",
        "req_body_truncated": False,
        "resp_body_truncated": False,
        "error": None,
    }
    base.update(overrides)
    return base


def test_flow_default_redaction_and_counts():
    flow = _flow()
    out = redact_flow(flow)

    assert out["url"] == f"https://api.example.com/v1/items?api_key={placeholder('AKIA')}&page=2"
    assert out["path"] == f"/v1/items?api_key={placeholder('AKIA')}&page=2"
    assert out["req_headers"] == [
        ["Host", "api.example.com"],
        ["Authorization", placeholder("Bearer abc")],
        ["Cookie", placeholder("sid=1")],
        ["Content-Type", "application/json"],
    ]
    assert out["resp_headers"] == [
        ["Set-Cookie", placeholder("sid=2; HttpOnly")],
        ["Content-Type", "application/json; charset=utf-8"],
    ]
    assert json.loads(out["req_body"]) == {
        "password": placeholder(json.dumps("pw")),
        "name": "n",
    }
    assert json.loads(out["resp_body"]) == {"token": placeholder(json.dumps("tk")), "ok": True}
    assert out["redactions"] == {"headers": 1, "cookies": 2, "query": 2, "body": 2}


def test_flow_keeps_keys_and_untouched_fields():
    flow = _flow()
    out = redact_flow(flow)
    assert set(out) == set(flow) | {"redactions"}
    assert out["id"] == 1
    assert out["method"] == "POST"
    assert out["ts"] == 1700000000.5
    assert out["req_body_truncated"] is False
    assert out["error"] is None


def test_flow_does_not_mutate_input():
    flow = _flow()
    snapshot = copy.deepcopy(flow)
    redact_flow(flow)
    assert flow == snapshot


def test_flow_round_trips_through_json():
    out = redact_flow(_flow())
    assert json.loads(json.dumps(out)) == out


def test_flow_reveal_all_is_verbatim_and_zero_counts():
    flow = _flow()
    out = redact_flow(flow, reveal="all")
    assert out["url"] == flow["url"]
    assert out["path"] == flow["path"]
    assert out["req_headers"] == [list(h) for h in flow["req_headers"]]
    assert out["resp_headers"] == [list(h) for h in flow["resp_headers"]]
    assert out["req_body"] == flow["req_body"].decode()
    assert out["resp_body"] == flow["resp_body"].decode()
    assert out["redactions"] == ZERO_COUNTS


def test_flow_reveal_cookies_only():
    out = redact_flow(_flow(), reveal="cookies")
    assert out["req_headers"][1] == ["Authorization", placeholder("Bearer abc")]
    assert out["req_headers"][2] == ["Cookie", "sid=1"]
    assert out["redactions"] == {"headers": 1, "cookies": 0, "query": 2, "body": 2}


def test_flow_reveal_body_only():
    out = redact_flow(_flow(), reveal=["body"])
    assert out["req_body"] == '{"password":"pw","name":"n"}'
    assert out["redactions"] == {"headers": 1, "cookies": 2, "query": 2, "body": 0}


def test_flow_missing_fields_stay_missing():
    out = redact_flow({"id": 1})
    assert out == {"id": 1, "redactions": ZERO_COUNTS}


def test_flow_none_fields_handled():
    flow = _flow(
        url=None,
        path=None,
        req_headers=None,
        req_body=None,
        resp_body=None,
        req_content_type=None,
        resp_content_type=None,
    )
    out = redact_flow(flow)
    assert out["url"] == ""
    assert out["path"] == ""
    assert out["req_headers"] == []
    assert out["req_body"] == ""
    assert out["resp_body"] == ""
    assert json.loads(json.dumps(out)) == out


def test_flow_content_type_falls_back_to_header():
    flow = {
        "req_body": b'{"token":"x"}',
        "req_headers": [["Content-Type", "application/json"]],
    }
    out = redact_flow(flow)
    assert json.loads(out["req_body"]) == {"token": placeholder(json.dumps("x"))}
    assert out["redactions"]["body"] == 1


def test_flow_non_json_body_counts_nothing():
    flow = _flow(req_content_type="text/plain", req_body=b"password=hunter2")
    out = redact_flow(flow)
    assert out["req_body"] == "password=hunter2"


def test_flow_invalid_json_body_counts_one():
    flow = _flow(req_body=b'{"password": "x",', resp_body=None)
    out = redact_flow(flow)
    assert out["req_body"] == placeholder(b'{"password": "x",')
    assert out["redactions"]["body"] == 1


def test_flow_binary_body_summarised_and_not_counted():
    raw = b"\x00\xffbinary"
    out = redact_flow(_flow(req_body=raw, resp_body=None))
    assert out["req_body"] == f"[binary {len(raw)} bytes sha={_sha8(raw)}]"
    # Binary summaries are not counted as redactions; only replaced secret values are.
    assert out["redactions"]["body"] == 0
    assert json.loads(json.dumps(out)) == out


def test_flow_extra_fields_copied_and_made_json_safe():
    nested = {"nested": [1, 2]}
    flow = _flow(extra=nested, raw=b"\x01\x02", note=object())
    out = redact_flow(flow)
    assert out["extra"] == {"nested": [1, 2]}
    assert out["extra"] is not nested
    assert out["raw"].startswith("[binary 2 bytes sha=")
    assert isinstance(out["note"], str)
    assert json.loads(json.dumps(out)) == out


def test_flow_malformed_top_level_is_tolerated():
    assert redact_flow(None) == {"redactions": ZERO_COUNTS}


def test_flow_reveal_is_validated():
    with pytest.raises(ValueError, match="unknown reveal category"):
        redact_flow(_flow(), reveal="bogus")


# --- malformed arguments ----------------------------------------------------


def test_body_with_unknown_content_type_none_is_returned_as_text():
    assert redact_body(b'{"a":1}', None) == '{"a":1}'
