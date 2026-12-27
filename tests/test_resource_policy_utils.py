import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import boto3
from botocore.stub import Stubber

from access_undenied_aws import common, resource_policy_utils


class ResourcePolicyTests(unittest.TestCase):
    def test_get_ecr_repository_policy(self):
        self.check_ecr_repository_policy("123456789012")

    def test_get_ecr_repository_policy_in_another_account(self):
        self.check_ecr_repository_policy("210987654321")

    def check_ecr_repository_policy(self, caller_account_id):
        region = "us-west-2"
        account_id = "123456789012"
        repository_name = "example/images"
        repository_arn = f"arn:aws:ecr:{region}:{account_id}:repository/{repository_name}"
        policy_text = '{"Version":"2012-10-17","Statement":[]}'

        client = boto3.client(
            "ecr",
            region_name=region,
            aws_access_key_id="fixture",
            aws_secret_access_key="fixture",
        )
        config = common.Config()
        config.account_id = caller_account_id
        config.session = Mock(spec=boto3.Session)
        repository_session = config.session
        if caller_account_id != account_id:
            config.session.client.side_effect = AssertionError(
                "ECR must use the repository account session"
            )
            repository_session = Mock(spec=boto3.Session)
        repository_session.client.return_value = client
        event = SimpleNamespace(
            resource=common.Resource(repository_arn, account_id),
            iam_permission="ecr:BatchGetImage",
        )

        with patch.object(
            resource_policy_utils,
            "_get_resource_account_session",
            return_value=repository_session,
        ) as get_account_session, Stubber(client) as stubber:
            stubber.add_response(
                "get_repository_policy",
                {
                    "registryId": account_id,
                    "repositoryName": repository_name,
                    "policyText": policy_text,
                },
                {"repositoryName": repository_name},
            )
            policy = resource_policy_utils.get_resource_policy(config, event, region)
            stubber.assert_no_pending_responses()

        get_account_session.assert_called_once_with(config, event.resource)
        repository_session.client.assert_called_once_with("ecr", region_name=region)
        self.assertIsNotNone(policy)
        self.assertEqual(policy.attachment_target_arn, repository_arn)
        self.assertEqual(policy.policy_document, policy_text)
        self.assertEqual(policy.policy_type, common.PolicyType.RESOURCE_POLICY)
