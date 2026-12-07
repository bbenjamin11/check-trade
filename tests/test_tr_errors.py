from services.tr_sync_service import describe_tr_error


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class _HTTPError(Exception):
    def __init__(self, resp):
        super().__init__("boom +33612345678")
        self.response = resp


def test_rate_limit_with_wait():
    e = _HTTPError(_Resp(429, {"errors": [{"errorCode": "TOO_MANY_REQUESTS",
                                           "meta": {"nextAttemptInSeconds": 120}}]}))
    msg = describe_tr_error(e)
    assert "HTTP 429" in msg and "120" in msg


def test_unauthorized_without_body_and_no_leak():
    msg = describe_tr_error(_HTTPError(_Resp(401, ValueError("not json"))))
    assert "HTTP 401" in msg and "+336" not in msg


def test_waf_value_error():
    assert "WAF" in describe_tr_error(ValueError("blocked ... AWS WAF token is missing"))


def test_other_exception():
    assert describe_tr_error(RuntimeError("x")) == "RuntimeError"
