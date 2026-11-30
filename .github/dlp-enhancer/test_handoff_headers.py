import os
import unittest
from unittest.mock import patch

import handoff


class HandoffHeaderTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            'BACKEND_ORIGIN': 'https://staging.example.com',
            'BACKEND_TOKEN': 'backend-fixture',
            'EDGE_TOKEN': 'edge-fixture',
            'RUN_KEY': '1.1',
        })
        env.start()
        self.addCleanup(env.stop)

    @patch.object(handoff, 'build_opener')
    def test_claim_and_outcome_send_both_credentials(self, build_opener):
        client = build_opener.return_value
        client.open.return_value.__enter__.return_value.read.return_value = b'{}'
        for operation in ('claim', 'outcome'):
            with self.subTest(operation=operation):
                handoff.request(operation, {})
                request = client.open.call_args.args[0]
                self.assertEqual(request.get_header('X-dlp-enhancer-token'), 'edge-fixture')
                self.assertEqual(request.get_header('Authorization'), 'Bearer backend-fixture')

    @patch.object(handoff, 'build_opener')
    def test_empty_edge_token_stops_before_sending(self, build_opener):
        os.environ['EDGE_TOKEN'] = ''
        with self.assertRaisesRegex(SystemExit, 'DLP_ENHANCER_EDGE_TOKEN'):
            handoff.request('claim', {})
        build_opener.assert_not_called()
