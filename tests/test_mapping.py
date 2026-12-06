"""Unit tests for event filtering and field mapping (Sub-phase 3.1).

Run from the project root:   python -m unittest discover -s tests -v
No servers needed.
"""
import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "starter"))
from webhook import MappingError, map_payment  # noqa: E402

FIXTURES = ROOT / "fixtures"
CONTRACT_FIELDS = {"event_id", "session_id", "amount_total", "currency",
                   "payment_status", "customer_email", "plan"}


def load(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def paid():
    return load("checkout_completed.json")


class HappyPath(unittest.TestCase):
    def test_maps_all_seven_fields_exactly(self):
        self.assertEqual(map_payment(paid()), {
            "event_id": "evt_zenith_001",
            "session_id": "cs_test_zenith_001",
            "amount_total": 4900,
            "currency": "usd",
            "payment_status": "paid",
            "customer_email": "billing@example.com",
            "plan": "starter_monthly",
        })

    def test_exactly_seven_fields(self):
        self.assertEqual(set(map_payment(paid())), CONTRACT_FIELDS)

    def test_amount_is_int_in_minor_units_not_divided(self):
        out = map_payment(paid())
        self.assertIs(type(out["amount_total"]), int)
        self.assertEqual(out["amount_total"], 4900)

    def test_zero_amount_is_valid(self):
        e = paid(); e["data"]["object"]["amount_total"] = 0
        self.assertEqual(map_payment(e)["amount_total"], 0)

    def test_uppercase_currency_is_lowercased(self):
        e = paid(); e["data"]["object"]["currency"] = "USD"
        self.assertEqual(map_payment(e)["currency"], "usd")

    def test_input_event_is_not_modified(self):
        e = paid(); before = copy.deepcopy(e)
        map_payment(e)
        self.assertEqual(e, before)

    def test_extra_data_is_never_copied_out(self):
        e = paid()
        e["data"]["object"]["payment_method_details"] = {"card": {"last4": "4242"}}
        e["data"]["object"]["customer_details"]["name"] = "Some Person"
        e["data"]["object"]["metadata"]["internal_note"] = "secret-note"
        text = json.dumps(map_payment(e))
        for leaked in ("4242", "Some Person", "secret-note", "payment_method_details"):
            self.assertNotIn(leaked, text)


class IgnoredEvents(unittest.TestCase):
    def test_other_event_type_ignored(self):
        self.assertIsNone(map_payment(load("ignored_event.json")))

    def test_unpaid_session_ignored(self):
        self.assertIsNone(map_payment(load("checkout_unpaid.json")))

    def test_no_payment_required_ignored(self):
        e = paid(); e["data"]["object"]["payment_status"] = "no_payment_required"
        self.assertIsNone(map_payment(e))

    def test_missing_payment_status_ignored(self):
        e = paid(); del e["data"]["object"]["payment_status"]
        self.assertIsNone(map_payment(e))

    def test_paid_status_wrong_case_ignored(self):
        e = paid(); e["data"]["object"]["payment_status"] = "PAID"
        self.assertIsNone(map_payment(e))

    def test_event_without_type_ignored(self):
        e = paid(); del e["type"]
        self.assertIsNone(map_payment(e))

    def test_other_type_ignored_even_if_data_is_garbage(self):
        self.assertIsNone(map_payment({"type": "customer.created", "data": 5}))

    def test_unpaid_ignored_even_if_other_fields_missing(self):
        e = paid(); e["data"]["object"]["payment_status"] = "unpaid"
        del e["data"]["object"]["amount_total"]
        self.assertIsNone(map_payment(e))


class MissingOrInvalidFields(unittest.TestCase):
    def assertInvalid(self, event, field):
        with self.assertRaises(MappingError) as ctx:
            map_payment(event)
        self.assertIn(field, str(ctx.exception))

    def test_case_09_fixture_missing_amount_total(self):
        self.assertInvalid(load("checkout_missing_amount.json"), "amount_total")

    def test_missing_event_id(self):
        e = paid(); del e["id"]; self.assertInvalid(e, "event_id")

    def test_missing_session_id(self):
        e = paid(); del e["data"]["object"]["id"]; self.assertInvalid(e, "session_id")

    def test_missing_amount_total(self):
        e = paid(); del e["data"]["object"]["amount_total"]; self.assertInvalid(e, "amount_total")

    def test_missing_currency(self):
        e = paid(); del e["data"]["object"]["currency"]; self.assertInvalid(e, "currency")

    def test_missing_customer_details(self):
        e = paid(); del e["data"]["object"]["customer_details"]; self.assertInvalid(e, "customer_email")

    def test_missing_email_key(self):
        e = paid(); del e["data"]["object"]["customer_details"]["email"]; self.assertInvalid(e, "customer_email")

    def test_missing_metadata(self):
        e = paid(); del e["data"]["object"]["metadata"]; self.assertInvalid(e, "plan")

    def test_missing_plan(self):
        e = paid(); del e["data"]["object"]["metadata"]["plan"]; self.assertInvalid(e, "plan")

    def test_missing_data_on_completed_event(self):
        e = paid(); del e["data"]; self.assertInvalid(e, "data.object")

    def test_data_object_not_a_dict(self):
        e = paid(); e["data"]["object"] = ["x"]; self.assertInvalid(e, "data.object")

    def test_amount_wrong_types(self):
        for bad in (49.0, "4900", True, False, None, [4900], -1):
            e = paid(); e["data"]["object"]["amount_total"] = bad
            with self.subTest(bad=bad):
                self.assertInvalid(e, "amount_total")

    def test_currency_bad_values(self):
        for bad in ("us", "usdd", "", "12a", "u$d", "\u00fcsd", 840, None):
            e = paid(); e["data"]["object"]["currency"] = bad
            with self.subTest(bad=bad):
                self.assertInvalid(e, "currency")

    def test_email_bad_values(self):
        for bad in ("", "   ", 5, None, ["a@b.c"]):
            e = paid(); e["data"]["object"]["customer_details"]["email"] = bad
            with self.subTest(bad=bad):
                self.assertInvalid(e, "customer_email")

    def test_plan_bad_values(self):
        for bad in ("", "  ", 3, None):
            e = paid(); e["data"]["object"]["metadata"]["plan"] = bad
            with self.subTest(bad=bad):
                self.assertInvalid(e, "plan")

    def test_customer_details_or_metadata_wrong_type(self):
        e = paid(); e["data"]["object"]["customer_details"] = "x"; self.assertInvalid(e, "customer_email")
        e = paid(); e["data"]["object"]["metadata"] = None; self.assertInvalid(e, "plan")

    def test_event_id_and_session_id_bad_values(self):
        e = paid(); e["id"] = 123; self.assertInvalid(e, "event_id")
        e = paid(); e["data"]["object"]["id"] = ""; self.assertInvalid(e, "session_id")

    def test_error_message_never_contains_received_values(self):
        e = paid(); e["data"]["object"]["amount_total"] = "SECRET-VALUE-123"
        with self.assertRaises(MappingError) as ctx:
            map_payment(e)
        self.assertNotIn("SECRET-VALUE-123", str(ctx.exception))
        self.assertNotIn("billing@example.com", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
