class Thing:
    pass


def test_missing_hook():
    assert Thing.missing_hook() is None
