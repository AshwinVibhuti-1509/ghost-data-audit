import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import intent_is_deletion

class RequestIntentRegression(unittest.TestCase):
    def test_informal_account_closure(self):
        self.assertTrue(intent_is_deletion("I haven't used this account in years and would like it closed. Please remove the profile and personal details."))

    def test_deleting_inflection(self):
        self.assertTrue(intent_is_deletion("I'm deleting my account. Please also anonymize analytics."))

    def test_search_residue_followup(self):
        self.assertTrue(intent_is_deletion("My account page is gone but my old profile still appears in search. Can you remove that search result?"))

    def test_verification_of_prior_deletion(self):
        self.assertTrue(intent_is_deletion("I found an old report saying my account still existed. Please check the latest state and confirm that the profile is gone and remaining records cannot identify me."))

    def test_no_account_deletion_consent(self):
        self.assertFalse(intent_is_deletion("Please unsubscribe me from promotional emails. Do not delete my account."))

    def test_copy_of_data_is_not_deletion(self):
        self.assertFalse(intent_is_deletion("Please send me a copy of my purchase data for download."))

if __name__ == '__main__':
    unittest.main()
