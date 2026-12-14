"""Harness custom Checkov check HX_AZURE_1: storage accounts must not allow anonymous blob access.

Checkov's own check for this (CKV_AZURE_190) covers Terraform only. Checkov reads Bicep by
converting each resource to its ARM shape, so an ARM resource check also runs on Bicep files.
A missing allowBlobPublicAccess fails too: the safe value should be explicit.
"""
from __future__ import annotations

from typing import Any

from checkov.arm.base_resource_check import BaseResourceCheck
from checkov.common.models.enums import CheckCategories, CheckResult


class StorageBlobPublicAccessDisabled(BaseResourceCheck):
    def __init__(self) -> None:
        super().__init__(
            name="Ensure storage accounts set allowBlobPublicAccess to false",
            id="HX_AZURE_1",
            categories=(CheckCategories.GENERAL_SECURITY,),
            supported_resources=("Microsoft.Storage/storageAccounts",),
        )

    def scan_resource_conf(self, conf: dict[str, Any]) -> CheckResult:
        props = conf.get("properties") or {}
        if not isinstance(props, dict):
            return CheckResult.FAILED
        value = props.get("allowBlobPublicAccess")
        if isinstance(value, list) and len(value) == 1:
            value = value[0]
        if value is False or (isinstance(value, str) and value.strip().lower() == "false"):
            return CheckResult.PASSED
        return CheckResult.FAILED

    def get_evaluated_keys(self) -> list[str]:
        return ["properties/allowBlobPublicAccess"]


check = StorageBlobPublicAccessDisabled()
