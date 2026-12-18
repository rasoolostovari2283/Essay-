"""
Tier-1 Sandboxed Staging Engine & Schema Validation for GuardMAS.
Enforces deterministic argument schema validation for uncommitted actions
and buffers staged operations in an isolated sandbox, decoupling autonomous
computation from live external state mutation.
Also provides Batched Execution Manifests to mitigate Human Approval Fatigue.
"""

from typing import Dict, Any, List, Optional, Set, Callable
from dataclasses import dataclass, field
import re
import time
import hashlib
import uuid


class SchemaValidationError(Exception):
    """Raised when tool arguments fail deterministic schema or constraint checks."""
    pass


@dataclass
class ParameterConstraint:
    """Deterministic constraint definition for a tool argument."""
    param_type: type
    regex_pattern: Optional[str] = None
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    max_length: Optional[int] = None
    allowed_values: Optional[Set[Any]] = None
    disallowed_substrings: List[str] = field(default_factory=lambda: ["<script", "DROP TABLE", "--", "rm -rf", "../"])

    def validate(self, param_name: str, value: Any):
        # 1. Type validation
        if not isinstance(value, self.param_type):
            raise SchemaValidationError(
                f"Parameter '{param_name}' must be of type {self.param_type.__name__}, got {type(value).__name__}."
            )

        # 2. String constraints
        if isinstance(value, str):
            if self.max_length and len(value) > self.max_length:
                raise SchemaValidationError(
                    f"Parameter '{param_name}' length ({len(value)}) exceeds maximum allowed length ({self.max_length})."
                )
            for bad_sub in self.disallowed_substrings:
                if bad_sub.lower() in value.lower():
                    raise SchemaValidationError(
                        f"Parameter '{param_name}' contains disallowed control substring: '{bad_sub}'."
                    )
            if self.regex_pattern and not re.fullmatch(self.regex_pattern, value):
                raise SchemaValidationError(
                    f"Parameter '{param_name}' value does not match required regex pattern: '{self.regex_pattern}'."
                )

        # 3. Numeric constraints
        if isinstance(value, (int, float)):
            if self.min_value is not None and value < self.min_value:
                raise SchemaValidationError(
                    f"Parameter '{param_name}' value ({value}) is less than minimum {self.min_value}."
                )
            if self.max_value is not None and value > self.max_value:
                raise SchemaValidationError(
                    f"Parameter '{param_name}' value ({value}) exceeds maximum {self.max_value}."
                )

        # 4. Enum / Allowed values
        if self.allowed_values is not None and value not in self.allowed_values:
            raise SchemaValidationError(
                f"Parameter '{param_name}' value '{value}' is not in allowed set: {self.allowed_values}."
            )


@dataclass
class ToolSchema:
    """Schema declaration governing argument bounds for a tool."""
    tool_name: str
    required_params: Set[str] = field(default_factory=set)
    param_constraints: Dict[str, ParameterConstraint] = field(default_factory=dict)

    def validate_arguments(self, tool_kwargs: Dict[str, Any]):
        """Validates all provided arguments against schema rules."""
        for req in self.required_params:
            if req not in tool_kwargs:
                raise SchemaValidationError(f"Missing required parameter '{req}' for tool '{self.tool_name}'.")

        for param_name, value in tool_kwargs.items():
            if param_name in self.param_constraints:
                self.param_constraints[param_name].validate(param_name, value)


@dataclass
class StagedOperation:
    """An uncommitted operation buffered in the Tier-1 sandbox."""
    staging_id: str
    agent_id: str
    tool_name: str
    tool_args: tuple
    tool_kwargs: Dict[str, Any]
    args_hash: str
    created_at: float = field(default_factory=time.time)
    status: str = "STAGED"  # STAGED, COMMITTED, CANCELLED


@dataclass
class ExecutionManifest:
    """
    Batched execution manifest consolidating multiple staged operations across a workflow.
    Mitigates Human Approval Fatigue by allowing a single review/grant for an entire pipeline.
    """
    manifest_id: str
    workflow_id: str
    staged_operations: List[StagedOperation]
    manifest_hash: str = ""

    def compute_manifest_hash(self) -> str:
        """Computes deterministic digest over all staged operations in the manifest."""
        digests = [f"{op.staging_id}:{op.tool_name}:{op.args_hash}" for op in self.staged_operations]
        combined = f"{self.workflow_id}:" + ";".join(digests)
        self.manifest_hash = hashlib.sha256(combined.encode()).hexdigest()
        return self.manifest_hash


class SandboxedStagingManager:
    """
    Tier-1 Sandbox Staging Manager.
    Buffers uncommitted operations, enforces schema validation, and organizes
    batched execution manifests for atomic step-up commits.
    """
    def __init__(self):
        self.schemas: Dict[str, ToolSchema] = {}
        self.staging_buffer: Dict[str, StagedOperation] = {}
        self.manifests: Dict[str, ExecutionManifest] = {}

    def register_schema(self, schema: ToolSchema):
        """Registers parameter validation schema for a tool."""
        self.schemas[schema.tool_name] = schema

    def validate_tool_args(self, tool_name: str, tool_kwargs: Dict[str, Any]):
        """Validates arguments against registered schema if present."""
        if tool_name in self.schemas:
            self.schemas[tool_name].validate_arguments(tool_kwargs)

    def stage_operation(
        self,
        agent_id: str,
        tool_name: str,
        tool_args: tuple = (),
        tool_kwargs: Optional[Dict[str, Any]] = None,
        args_hash: str = ""
    ) -> StagedOperation:
        """
        Validates schema and buffers operation in Tier-1 isolated staging environment.
        Produces no side-effects on live external systems.
        """
        if tool_kwargs is None:
            tool_kwargs = {}

        # 1. Enforce schema constraints
        self.validate_tool_args(tool_name, tool_kwargs)

        # 2. Buffer in sandbox
        staging_id = f"stage_{uuid.uuid4().hex[:12]}"
        staged_op = StagedOperation(
            staging_id=staging_id,
            agent_id=agent_id,
            tool_name=tool_name,
            tool_args=tool_args,
            tool_kwargs=tool_kwargs,
            args_hash=args_hash
        )
        self.staging_buffer[staging_id] = staged_op
        return staged_op

    def create_batched_manifest(self, workflow_id: str, staging_ids: List[str]) -> ExecutionManifest:
        """
        Groups multiple staged operations into a single reviewable manifest.
        Reduces supervisor interactions from O(N) to O(1), preventing approval fatigue.
        """
        ops = []
        for sid in staging_ids:
            if sid not in self.staging_buffer:
                raise KeyError(f"Staged operation '{sid}' not found in staging buffer.")
            ops.append(self.staging_buffer[sid])

        manifest_id = f"manifest_{uuid.uuid4().hex[:12]}"
        manifest = ExecutionManifest(
            manifest_id=manifest_id,
            workflow_id=workflow_id,
            staged_operations=ops
        )
        manifest.compute_manifest_hash()
        self.manifests[manifest_id] = manifest
        return manifest

    def get_staged_operation(self, staging_id: str) -> Optional[StagedOperation]:
        return self.staging_buffer.get(staging_id)

    def mark_committed(self, staging_id: str):
        if staging_id in self.staging_buffer:
            self.staging_buffer[staging_id].status = "COMMITTED"
