"""
EVM Emulator Module

This module implements an EVM (Ethereum Virtual Machine) emulator that
can execute EVM bytecode for smart contract analysis and debugging.
The emulator works with the EVM tracer to collect detailed execution information.
"""

import asyncio
import copy
import json
import logging
import time
from collections.abc import Callable
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .evm_tracer import EVMTracer, TraceEvent


# Precompiled contracts addresses (Ethereum)
PRECOMPILED_CONTRACTS = {
    "0x0000000000000000000000000000000000000001": "ecrecover",
    "0x0000000000000000000000000000000000000002": "sha256",
    "0x0000000000000000000000000000000000000003": "ripemd160",
    "0x0000000000000000000000000000000000000004": "identity",
    "0x0000000000000000000000000000000000000005": "modexp",
    "0x0000000000000000000000000000000000000006": "ecadd",
    "0x0000000000000000000000000000000000000007": "ecmul",
    "0x0000000000000000000000000000000000000008": "ecpairing",
    "0x0000000000000000000000000000000000000009": "blake2f",
}

# Gas costs (simplified - in a real implementation, these would be more accurate)
# Reference: https://ethereum.github.io/yellowpaper/paper.pdf
GAS_COSTS = {
    "DEFAULT": 1,  # Default gas cost for unspecified opcodes
    "STOP": 0,  # 0x00
    "ADD": 3,  # 0x01
    "MUL": 5,  # 0x02
    "SUB": 3,  # 0x03
    "DIV": 5,  # 0x04
    "SDIV": 5,  # 0x05
    "MOD": 5,  # 0x06
    "SMOD": 5,  # 0x07
    "ADDMOD": 8,  # 0x08
    "MULMOD": 8,  # 0x09
    "EXP": 10,  # 0x0A
    "SIGNEXTEND": 5,  # 0x0B
    "LT": 3,  # 0x10
    "GT": 3,  # 0x11
    "SLT": 3,  # 0x12
    "SGT": 3,  # 0x13
    "EQ": 3,  # 0x14
    "ISZERO": 3,  # 0x15
    "AND": 3,  # 0x16
    "OR": 3,  # 0x17
    "XOR": 3,  # 0x18
    "NOT": 3,  # 0x19
    "BYTE": 3,  # 0x1A
    "SHL": 3,  # 0x1B
    "SHR": 3,  # 0x1C
    "SAR": 3,  # 0x1D
    "SHA3": 30,  # 0x20
    "ADDRESS": 2,  # 0x30
    "BALANCE": 100,  # 0x31
    "ORIGIN": 2,  # 0x32
    "CALLER": 2,  # 0x33
    "CALLVALUE": 2,  # 0x34
    "CALLDATALOAD": 3,  # 0x35
    "CALLDATASIZE": 2,  # 0x36
    "CALLDATACOPY": 3,  # 0x37
    "CODESIZE": 2,  # 0x38
    "CODECOPY": 3,  # 0x39
    "GASPRICE": 2,  # 0x3A
    "EXTCODESIZE": 100,  # 0x3B
    "EXTCODECOPY": 100,  # 0x3C
    "RETURNDATASIZE": 2,  # 0x3D
    "RETURNDATACOPY": 3,  # 0x3E
    "EXTCODEHASH": 100,  # 0x3F
    "BLOCKHASH": 20,  # 0x40
    "COINBASE": 2,  # 0x41
    "TIMESTAMP": 2,  # 0x42
    "NUMBER": 2,  # 0x43
    "DIFFICULTY": 2,  # 0x44
    "GASLIMIT": 2,  # 0x45
    "CHAINID": 2,  # 0x46
    "SELFBALANCE": 5,  # 0x47
    "POP": 2,  # 0x50
    "MLOAD": 3,  # 0x51
    "MSTORE": 3,  # 0x52
    "MSTORE8": 3,  # 0x53
    "SLOAD": 100,  # 0x54
    "SSTORE": 5000,  # 0x55
    "JUMP": 8,  # 0x56
    "JUMPI": 10,  # 0x57
    "PC": 2,  # 0x58
    "MSIZE": 2,  # 0x59
    "GAS": 2,  # 0x5A
    "JUMPDEST": 1,  # 0x5B
    "PUSH1": 3,  # 0x60
    # ... PUSH2-PUSH32 would have similar costs
    "DUP1": 3,  # 0x80
    # ... DUP2-DUP16 would have similar costs
    "SWAP1": 3,  # 0x90
    # ... SWAP2-SWAP16 would have similar costs
    "LOG0": 375,  # 0xA0
    "LOG1": 750,  # 0xA1
    "LOG2": 1125,  # 0xA2
    "LOG3": 1500,  # 0xA3
    "LOG4": 1875,  # 0xA4
    "CREATE": 32000,  # 0xF0
    "CALL": 100,  # 0xF1
    "CALLCODE": 100,  # 0xF2
    "RETURN": 0,  # 0xF3
    "DELEGATECALL": 100,  # 0xF4
    "CREATE2": 32000,  # 0xF5
    "STATICCALL": 100,  # 0xFA
    "REVERT": 0,  # 0xFD
    "INVALID": 0,  # 0xFE
    "SELFDESTRUCT": 5000,  # 0xFF
}


class EVMEmulationException(Exception):
    """Exception raised during EVM emulation"""

    pass


class EVMState:
    """
    EVM Execution State

    Represents the complete state of an EVM execution including
    memory, stack, storage, and gas.
    """

    def __init__(self) -> None:
        """Initialize the EVM state"""
        # Execution state
        self.pc = 0  # Program counter
        self.stack = []  # Stack (list of 32-byte values in hex format)
        self.memory = bytearray()  # Memory (bytes)
        self.storage = {}  # Storage (mapping of slots to values)

        # Gas tracking
        self.gas_limit = 10000000  # Gas limit for execution
        self.gas_used = 0  # Gas used so far

        # Call context
        self.address = ""  # Address of current contract
        self.caller = ""  # Address of caller
        self.callvalue = 0  # Value sent with call
        self.calldata = bytearray()  # Call data
        self.returndata = bytearray()  # Return data from last call

        # Block context
        self.block = {
            "number": 0,  # Block number
            "timestamp": int(time.time()),  # Block timestamp
            "coinbase": "0x0000000000000000000000000000000000000000",  # Miner address
            "difficulty": 0,  # Block difficulty
            "gaslimit": 10000000,  # Block gas limit
            "chainid": 1,  # Chain ID
        }

        # Environmental accounts state
        self.accounts = {}  # Account state (balance, code, storage)

    def clone(self) -> Any:
        """
        Create a deep copy of the current state

        Returns:
            A deep copy of the current state
        """
        new_state = EVMState()
        new_state.pc = self.pc
        new_state.stack = copy.deepcopy(self.stack)
        new_state.memory = self.memory.copy()
        new_state.storage = copy.deepcopy(self.storage)
        new_state.gas_limit = self.gas_limit
        new_state.gas_used = self.gas_used
        new_state.address = self.address
        new_state.caller = self.caller
        new_state.callvalue = self.callvalue
        new_state.calldata = self.calldata.copy()
        new_state.returndata = self.returndata.copy()
        new_state.block = copy.deepcopy(self.block)
        new_state.accounts = copy.deepcopy(self.accounts)
        return new_state


class EVMEmulator:
    """
    EVM Execution Emulator

    Provides a simplified emulation of the Ethereum Virtual Machine
    for analyzing and debugging smart contracts. The emulator supports
    most EVM opcodes and includes features like execution tracing,
    state snapshots, and gas estimation.

    Note: This is a simplified emulation for security analysis purposes
    and may not exactly match the behavior of a real Ethereum node in
    all details.
    """

    def __init__(self) -> None:
        """Initialize the EVM emulator"""
        self.logger = logging.getLogger("EVMEmulator")

        # Current execution state
        self.state = EVMState()

        # Contract code
        self.code = bytearray()  # Contract bytecode
        self.jumpdests = set()  # Valid jump destinations

        # Execution control
        self.running = False  # Whether execution is in progress
        self.success = False  # Whether execution completed successfully
        self.error = None  # Error message if execution failed
        self.breakpoints = {}  # Breakpoints for debugging

        # Dictionary mapping opcodes to their handler functions
        self.opcode_handlers = self._build_opcode_handlers()

        # External interfaces
        self.rpc_provider = None  # External RPC provider for some operations

    def _build_opcode_handlers(self) -> Dict[int, Callable]:
        """
        Build a dictionary mapping opcode values to handler functions

        Returns:
            Dictionary of opcode handlers
        """
        # This is a simplified mapping - in a full implementation,
        # all opcodes would be covered with their specific implementations
        return {
            0x00: self._op_stop,  # STOP
            0x01: self._op_add,  # ADD
            0x02: self._op_mul,  # MUL
            0x03: self._op_sub,  # SUB
            0x04: self._op_div,  # DIV
            0x10: self._op_lt,  # LT
            0x11: self._op_gt,  # GT
            0x14: self._op_eq,  # EQ
            0x15: self._op_iszero,  # ISZERO
            0x16: self._op_and,  # AND
            0x17: self._op_or,  # OR
            0x18: self._op_xor,  # XOR
            0x19: self._op_not,  # NOT
            0x1A: self._op_byte,  # BYTE
            0x1B: self._op_shl,  # SHL
            0x1C: self._op_shr,  # SHR
            0x20: self._op_sha3,  # SHA3
            0x30: self._op_address,  # ADDRESS
            0x31: self._op_balance,  # BALANCE
            0x32: self._op_origin,  # ORIGIN
            0x33: self._op_caller,  # CALLER
            0x34: self._op_callvalue,  # CALLVALUE
            0x35: self._op_calldataload,  # CALLDATALOAD
            0x36: self._op_calldatasize,  # CALLDATASIZE
            0x37: self._op_calldatacopy,  # CALLDATACOPY
            0x38: self._op_codesize,  # CODESIZE
            0x39: self._op_codecopy,  # CODECOPY
            0x3B: self._op_extcodesize,  # EXTCODESIZE
            0x3C: self._op_extcodecopy,  # EXTCODECOPY
            0x3D: self._op_returndatasize,  # RETURNDATASIZE
            0x3E: self._op_returndatacopy,  # RETURNDATACOPY
            0x41: self._op_coinbase,  # COINBASE
            0x42: self._op_timestamp,  # TIMESTAMP
            0x43: self._op_number,  # NUMBER
            0x44: self._op_difficulty,  # DIFFICULTY
            0x45: self._op_gaslimit,  # GASLIMIT
            0x50: self._op_pop,  # POP
            0x51: self._op_mload,  # MLOAD
            0x52: self._op_mstore,  # MSTORE
            0x53: self._op_mstore8,  # MSTORE8
            0x54: self._op_sload,  # SLOAD
            0x55: self._op_sstore,  # SSTORE
            0x56: self._op_jump,  # JUMP
            0x57: self._op_jumpi,  # JUMPI
            0x58: self._op_pc,  # PC
            0x59: self._op_msize,  # MSIZE
            0x5A: self._op_gas,  # GAS
            0x5B: self._op_jumpdest,  # JUMPDEST
            # PUSH1-PUSH32 (0x60-0x7F)
            0xA0: self._op_log0,  # LOG0
            0xA1: self._op_log1,  # LOG1
            0xA2: self._op_log2,  # LOG2
            0xA3: self._op_log3,  # LOG3
            0xA4: self._op_log4,  # LOG4
            0xF0: self._op_create,  # CREATE
            0xF1: self._op_call,  # CALL
            0xF3: self._op_return,  # RETURN
            0xF4: self._op_delegatecall,  # DELEGATECALL
            0xF5: self._op_create2,  # CREATE2
            0xFA: self._op_staticcall,  # STATICCALL
            0xFD: self._op_revert,  # REVERT
            0xFF: self._op_selfdestruct,  # SELFDESTRUCT
        }

    def _get_opcode_name(self, opcode: int) -> str:
        """
        Get the name of an opcode

        Args:
            opcode: Opcode value

        Returns:
            Opcode name
        """
        if 0x60 <= opcode <= 0x7F:  # PUSH1-PUSH32
            return f"PUSH{opcode - 0x5F}"
        if 0x80 <= opcode <= 0x8F:  # DUP1-DUP16
            return f"DUP{opcode - 0x7F}"
        if 0x90 <= opcode <= 0x9F:  # SWAP1-SWAP16
            return f"SWAP{opcode - 0x8F}"

        # Static mapping for other opcodes
        opcode_names = {
            0x00: "STOP",
            0x01: "ADD",
            0x02: "MUL",
            0x03: "SUB",
            0x04: "DIV",
            0x05: "SDIV",
            0x06: "MOD",
            0x07: "SMOD",
            0x08: "ADDMOD",
            0x09: "MULMOD",
            0x0A: "EXP",
            0x0B: "SIGNEXTEND",
            0x10: "LT",
            0x11: "GT",
            0x12: "SLT",
            0x13: "SGT",
            0x14: "EQ",
            0x15: "ISZERO",
            0x16: "AND",
            0x17: "OR",
            0x18: "XOR",
            0x19: "NOT",
            0x1A: "BYTE",
            0x1B: "SHL",
            0x1C: "SHR",
            0x1D: "SAR",
            0x20: "SHA3",
            0x30: "ADDRESS",
            0x31: "BALANCE",
            0x32: "ORIGIN",
            0x33: "CALLER",
            0x34: "CALLVALUE",
            0x35: "CALLDATALOAD",
            0x36: "CALLDATASIZE",
            0x37: "CALLDATACOPY",
            0x38: "CODESIZE",
            0x39: "CODECOPY",
            0x3A: "GASPRICE",
            0x3B: "EXTCODESIZE",
            0x3C: "EXTCODECOPY",
            0x3D: "RETURNDATASIZE",
            0x3E: "RETURNDATACOPY",
            0x3F: "EXTCODEHASH",
            0x40: "BLOCKHASH",
            0x41: "COINBASE",
            0x42: "TIMESTAMP",
            0x43: "NUMBER",
            0x44: "DIFFICULTY",
            0x45: "GASLIMIT",
            0x46: "CHAINID",
            0x47: "SELFBALANCE",
            0x50: "POP",
            0x51: "MLOAD",
            0x52: "MSTORE",
            0x53: "MSTORE8",
            0x54: "SLOAD",
            0x55: "SSTORE",
            0x56: "JUMP",
            0x57: "JUMPI",
            0x58: "PC",
            0x59: "MSIZE",
            0x5A: "GAS",
            0x5B: "JUMPDEST",
            0xA0: "LOG0",
            0xA1: "LOG1",
            0xA2: "LOG2",
            0xA3: "LOG3",
            0xA4: "LOG4",
            0xF0: "CREATE",
            0xF1: "CALL",
            0xF2: "CALLCODE",
            0xF3: "RETURN",
            0xF4: "DELEGATECALL",
            0xF5: "CREATE2",
            0xFA: "STATICCALL",
            0xFD: "REVERT",
            0xFE: "INVALID",
            0xFF: "SELFDESTRUCT",
        }

        return opcode_names.get(opcode, f"UNKNOWN_{hex(opcode)}")

    def _get_gas_cost(self, opcode: int) -> int:
        """
        Get the gas cost of an opcode

        Args:
            opcode: Opcode value

        Returns:
            Gas cost
        """
        opcode_name = self._get_opcode_name(opcode)
        return GAS_COSTS.get(opcode_name, GAS_COSTS["DEFAULT"])

    def _consume_gas(self, amount: int) -> None:
        """
        Consume gas for execution

        Args:
            amount: Amount of gas to consume

        Raises:
            EVMEmulationException: If out of gas
        """
        self.state.gas_used += amount
        if self.state.gas_used > self.state.gas_limit:
            raise EVMEmulationException("Out of gas")

    async def scan_jumpdests(self) -> None:
        """
        Scan bytecode for valid JUMPDEST opcodes

        This is needed for validating jumps during execution.
        """
        self.jumpdests = set()
        i = 0
        while i < len(self.code):
            if self.code[i] == 0x5B:  # JUMPDEST
                self.jumpdests.add(i)

            # Skip data of PUSH operations
            if 0x60 <= self.code[i] <= 0x7F:  # PUSH1-PUSH32
                push_bytes = self.code[i] - 0x5F
                i += push_bytes

            i += 1

    def _stack_pop(self) -> bytes:
        """
        Pop a value from the stack

        Returns:
            Popped value

        Raises:
            EVMEmulationException: If stack underflow
        """
        if not self.state.stack:
            raise EVMEmulationException("Stack underflow")
        return self.state.stack.pop()

    def _stack_push(self, value: bytes) -> None:
        """
        Push a value onto the stack

        Args:
            value: Value to push

        Raises:
            EVMEmulationException: If stack overflow
        """
        if len(self.state.stack) >= 1024:
            raise EVMEmulationException("Stack overflow")
        self.state.stack.append(value)

    def _memory_extend(self, offset: int, size: int) -> None:
        """
        Extend memory to accommodate a new region

        Args:
            offset: Memory offset
            size: Size of region
        """
        required_size = offset + size
        if required_size > len(self.state.memory):
            # Extend memory with zeros
            self.state.memory.extend(bytes(required_size - len(self.state.memory)))

    def _memory_store(self, offset: int, value: bytes) -> None:
        """
        Store a value in memory

        Args:
            offset: Memory offset
            value: Value to store
        """
        self._memory_extend(offset, len(value))
        for i, b in enumerate(value):
            self.state.memory[offset + i] = b

    def _memory_load(self, offset: int, size: int) -> bytes:
        """
        Load a value from memory

        Args:
            offset: Memory offset
            size: Size to load

        Returns:
            Loaded value
        """
        self._memory_extend(offset, size)
        return bytes(self.state.memory[offset : offset + size])

    def _storage_load(self, slot: bytes) -> bytes:
        """
        Load a value from storage

        Args:
            slot: Storage slot

        Returns:
            Stored value
        """
        slot_hex = f"0x{slot.hex()}"
        return bytes.fromhex(self.state.storage.get(slot_hex, "0" * 64))

    def _storage_store(self, slot: bytes, value: bytes) -> None:
        """
        Store a value in storage

        Args:
            slot: Storage slot
            value: Value to store
        """
        slot_hex = f"0x{slot.hex()}"
        value_hex = f"0x{value.hex()}"
        self.state.storage[slot_hex] = value_hex

    # Opcode implementations
    # These are simplified implementations for demonstration purposes

    def _op_stop(self) -> None:
        """Implement STOP operation"""
        self.running = False
        self.success = True

    def _op_add(self) -> None:
        """Implement ADD operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = (a + b) % (2**256)
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_mul(self) -> None:
        """Implement MUL operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = (a * b) % (2**256)
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_sub(self) -> None:
        """Implement SUB operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = (a - b) % (2**256)
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_div(self) -> None:
        """Implement DIV operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = (a // b) if b != 0 else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_lt(self) -> None:
        """Implement LT operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = 1 if a < b else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_gt(self) -> None:
        """Implement GT operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = 1 if a > b else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_eq(self) -> None:
        """Implement EQ operation"""
        a = self._stack_pop()
        b = self._stack_pop()
        result = 1 if a == b else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_iszero(self) -> None:
        """Implement ISZERO operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        result = 1 if a == 0 else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_and(self) -> None:
        """Implement AND operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = a & b
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_or(self) -> None:
        """Implement OR operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = a | b
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_xor(self) -> None:
        """Implement XOR operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        b = int.from_bytes(self._stack_pop(), byteorder="big")
        result = a ^ b
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_not(self) -> None:
        """Implement NOT operation"""
        a = int.from_bytes(self._stack_pop(), byteorder="big")
        result = (2**256 - 1) ^ a  # Bitwise NOT in 256-bit context
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_byte(self) -> None:
        """Implement BYTE operation"""
        pos = int.from_bytes(self._stack_pop(), byteorder="big")
        value = self._stack_pop()
        result = value[pos] if pos < 32 else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_shl(self) -> None:
        """Implement SHL operation"""
        shift = int.from_bytes(self._stack_pop(), byteorder="big")
        value = int.from_bytes(self._stack_pop(), byteorder="big")
        result = (value << shift) % (2**256) if shift < 256 else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_shr(self) -> None:
        """Implement SHR operation"""
        shift = int.from_bytes(self._stack_pop(), byteorder="big")
        value = int.from_bytes(self._stack_pop(), byteorder="big")
        result = value >> shift if shift < 256 else 0
        self._stack_push(result.to_bytes(32, byteorder="big"))

    def _op_sha3(self) -> None:
        """Implement SHA3 operation"""
        import hashlib

        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")
        data = self._memory_load(offset, size)
        result = hashlib.sha3_256(data).digest()
        self._stack_push(result)

    def _op_address(self) -> None:
        """Implement ADDRESS operation"""
        address_bytes = bytes.fromhex(self.state.address[2:].zfill(64))
        self._stack_push(address_bytes)

    def _op_balance(self) -> None:
        """Implement BALANCE operation"""
        address = self._stack_pop().hex()
        address = "0x" + address[-40:]  # Take last 20 bytes for address
        balance = self.state.accounts.get(address, {}).get("balance", 0)
        self._stack_push(balance.to_bytes(32, byteorder="big"))

    def _op_origin(self) -> None:
        """Implement ORIGIN operation"""
        # For simplicity, origin is the same as caller in our emulation
        address_bytes = bytes.fromhex(self.state.caller[2:].zfill(64))
        self._stack_push(address_bytes)

    def _op_caller(self) -> None:
        """Implement CALLER operation"""
        address_bytes = bytes.fromhex(self.state.caller[2:].zfill(64))
        self._stack_push(address_bytes)

    def _op_callvalue(self) -> None:
        """Implement CALLVALUE operation"""
        self._stack_push(self.state.callvalue.to_bytes(32, byteorder="big"))

    def _op_calldataload(self) -> None:
        """Implement CALLDATALOAD operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        data = bytearray(32)
        for i in range(32):
            if offset + i < len(self.state.calldata):
                data[i] = self.state.calldata[offset + i]
        self._stack_push(bytes(data))

    def _op_calldatasize(self) -> None:
        """Implement CALLDATASIZE operation"""
        self._stack_push(len(self.state.calldata).to_bytes(32, byteorder="big"))

    def _op_calldatacopy(self) -> None:
        """Implement CALLDATACOPY operation"""
        mem_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        data_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        length = int.from_bytes(self._stack_pop(), byteorder="big")

        data = bytearray(length)
        for i in range(length):
            if data_offset + i < len(self.state.calldata):
                data[i] = self.state.calldata[data_offset + i]

        self._memory_store(mem_offset, data)

    def _op_codesize(self) -> None:
        """Implement CODESIZE operation"""
        self._stack_push(len(self.code).to_bytes(32, byteorder="big"))

    def _op_codecopy(self) -> None:
        """Implement CODECOPY operation"""
        mem_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        code_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        length = int.from_bytes(self._stack_pop(), byteorder="big")

        data = bytearray(length)
        for i in range(length):
            if code_offset + i < len(self.code):
                data[i] = self.code[code_offset + i]

        self._memory_store(mem_offset, data)

    def _op_extcodesize(self) -> None:
        """Implement EXTCODESIZE operation"""
        address = self._stack_pop().hex()
        address = "0x" + address[-40:]  # Take last 20 bytes for address
        code_size = len(self.state.accounts.get(address, {}).get("code", b""))
        self._stack_push(code_size.to_bytes(32, byteorder="big"))

    def _op_extcodecopy(self) -> None:
        """Implement EXTCODECOPY operation"""
        address = self._stack_pop().hex()
        address = "0x" + address[-40:]  # Take last 20 bytes for address
        mem_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        code_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        length = int.from_bytes(self._stack_pop(), byteorder="big")

        ext_code = self.state.accounts.get(address, {}).get("code", b"")
        data = bytearray(length)
        for i in range(length):
            if code_offset + i < len(ext_code):
                data[i] = ext_code[code_offset + i]

        self._memory_store(mem_offset, data)

    def _op_returndatasize(self) -> None:
        """Implement RETURNDATASIZE operation"""
        self._stack_push(len(self.state.returndata).to_bytes(32, byteorder="big"))

    def _op_returndatacopy(self) -> None:
        """Implement RETURNDATACOPY operation"""
        mem_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        data_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        length = int.from_bytes(self._stack_pop(), byteorder="big")

        if data_offset + length > len(self.state.returndata):
            raise EVMEmulationException("Return data out of bounds")

        data = self.state.returndata[data_offset : data_offset + length]
        self._memory_store(mem_offset, data)

    def _op_coinbase(self) -> None:
        """Implement COINBASE operation"""
        coinbase = bytes.fromhex(self.state.block["coinbase"][2:].zfill(40))
        self._stack_push(bytes(12) + coinbase)  # Pad to 32 bytes

    def _op_timestamp(self) -> None:
        """Implement TIMESTAMP operation"""
        self._stack_push(self.state.block["timestamp"].to_bytes(32, byteorder="big"))

    def _op_number(self) -> None:
        """Implement NUMBER operation"""
        self._stack_push(self.state.block["number"].to_bytes(32, byteorder="big"))

    def _op_difficulty(self) -> None:
        """Implement DIFFICULTY operation"""
        self._stack_push(self.state.block["difficulty"].to_bytes(32, byteorder="big"))

    def _op_gaslimit(self) -> None:
        """Implement GASLIMIT operation"""
        self._stack_push(self.state.block["gaslimit"].to_bytes(32, byteorder="big"))

    def _op_pop(self) -> None:
        """Implement POP operation"""
        self._stack_pop()

    def _op_mload(self) -> None:
        """Implement MLOAD operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        value = self._memory_load(offset, 32)
        self._stack_push(value)

    def _op_mstore(self) -> None:
        """Implement MSTORE operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        value = self._stack_pop()
        self._memory_store(offset, value)

    def _op_mstore8(self) -> None:
        """Implement MSTORE8 operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        value = int.from_bytes(self._stack_pop(), byteorder="big") & 0xFF
        self._memory_extend(offset, 1)
        self.state.memory[offset] = value

    def _op_sload(self) -> None:
        """Implement SLOAD operation"""
        slot = self._stack_pop()
        value = self._storage_load(slot)
        self._stack_push(value)

    def _op_sstore(self) -> None:
        """Implement SSTORE operation"""
        slot = self._stack_pop()
        value = self._stack_pop()
        self._storage_store(slot, value)

    def _op_jump(self) -> bool:
        """Implement JUMP operation"""
        dest = int.from_bytes(self._stack_pop(), byteorder="big")
        if dest not in self.jumpdests:
            raise EVMEmulationException(f"Invalid jump destination: {dest}")
        self.state.pc = dest
        # No PC increment for this operation since we explicitly set PC
        return False

    def _op_jumpi(self) -> bool:
        """Implement JUMPI operation"""
        dest = int.from_bytes(self._stack_pop(), byteorder="big")
        condition = int.from_bytes(self._stack_pop(), byteorder="big")

        if condition != 0:
            if dest not in self.jumpdests:
                raise EVMEmulationException(f"Invalid jump destination: {dest}")
            self.state.pc = dest
            # No PC increment for this operation when jump is taken
            return False

        # Normal PC increment if jump is not taken
        return True

    def _op_pc(self) -> None:
        """Implement PC operation"""
        self._stack_push(self.state.pc.to_bytes(32, byteorder="big"))

    def _op_msize(self) -> None:
        """Implement MSIZE operation"""
        self._stack_push(len(self.state.memory).to_bytes(32, byteorder="big"))

    def _op_gas(self) -> None:
        """Implement GAS operation"""
        remaining_gas = self.state.gas_limit - self.state.gas_used
        self._stack_push(remaining_gas.to_bytes(32, byteorder="big"))

    def _op_jumpdest(self) -> None:
        """Implement JUMPDEST operation"""
        # No operation, just a marker for valid jump destinations
        pass

    def _op_push_n(self, n: int) -> None:
        """
        Implement PUSH<n> operations

        Args:
            n: Number of bytes to push (1-32)
        """
        if self.state.pc + n >= len(self.code):
            # Not enough bytes in code, pad with zeros
            data = self.code[self.state.pc + 1 :] + bytes(n - (len(self.code) - self.state.pc - 1))
        else:
            data = self.code[self.state.pc + 1 : self.state.pc + 1 + n]

        # Pad to 32 bytes
        padded_data = bytes(32 - len(data)) + data
        self._stack_push(padded_data)

        # Skip the data bytes in the next PC increment
        self.state.pc += n

    def _op_dup_n(self, n: int) -> None:
        """
        Implement DUP<n> operations

        Args:
            n: Stack position to duplicate (1-16)
        """
        if len(self.state.stack) < n:
            raise EVMEmulationException(f"Stack underflow for DUP{n}")

        value = self.state.stack[-n]
        self._stack_push(value)

    def _op_swap_n(self, n: int) -> None:
        """
        Implement SWAP<n> operations

        Args:
            n: Stack position to swap with top (1-16)
        """
        if len(self.state.stack) < n + 1:
            raise EVMEmulationException(f"Stack underflow for SWAP{n}")

        self.state.stack[-1], self.state.stack[-(n + 1)] = (
            self.state.stack[-(n + 1)],
            self.state.stack[-1],
        )

    def _op_log0(self) -> None:
        """Implement LOG0 operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")
        # Extract log data from memory
        data = self._memory_load(offset, size).hex()
        # In a real implementation, this would emit a log event

    def _op_log1(self) -> None:
        """Implement LOG1 operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")
        topic1 = self._stack_pop().hex()
        # Extract log data from memory
        data = self._memory_load(offset, size).hex()
        # In a real implementation, this would emit a log event

    def _op_log2(self) -> None:
        """Implement LOG2 operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")
        topic1 = self._stack_pop().hex()
        topic2 = self._stack_pop().hex()
        # Extract log data from memory
        data = self._memory_load(offset, size).hex()
        # In a real implementation, this would emit a log event

    def _op_log3(self) -> None:
        """Implement LOG3 operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")
        topic1 = self._stack_pop().hex()
        topic2 = self._stack_pop().hex()
        topic3 = self._stack_pop().hex()
        # Extract log data from memory
        data = self._memory_load(offset, size).hex()
        # In a real implementation, this would emit a log event

    def _op_log4(self) -> None:
        """Implement LOG4 operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")
        topic1 = self._stack_pop().hex()
        topic2 = self._stack_pop().hex()
        topic3 = self._stack_pop().hex()
        topic4 = self._stack_pop().hex()
        # Extract log data from memory
        data = self._memory_load(offset, size).hex()
        # In a real implementation, this would emit a log event

    def _op_create(self) -> None:
        """Implement CREATE operation"""
        value = int.from_bytes(self._stack_pop(), byteorder="big")
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")

        # In a real implementation, this would create a new contract
        # For our emulation, we'll just push a dummy address
        self._stack_push(bytes(32))

    def _op_call(self) -> None:
        """Implement CALL operation"""
        gas = int.from_bytes(self._stack_pop(), byteorder="big")
        addr = self._stack_pop().hex()
        addr = "0x" + addr[-40:]  # Take last 20 bytes for address
        value = int.from_bytes(self._stack_pop(), byteorder="big")
        args_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        args_size = int.from_bytes(self._stack_pop(), byteorder="big")
        ret_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        ret_size = int.from_bytes(self._stack_pop(), byteorder="big")

        # For precompiled contracts, we could implement their functionality here
        if addr.lower() in PRECOMPILED_CONTRACTS:
            # Simulate successful precompiled call
            self._stack_push((1).to_bytes(32, byteorder="big"))
            return

        # In a real implementation, this would call another contract
        # For our emulation, we'll just push success and set empty return data
        self.state.returndata = bytearray()
        self._stack_push((1).to_bytes(32, byteorder="big"))

    def _op_return(self) -> None:
        """Implement RETURN operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")

        # Extract return data from memory
        self.state.returndata = bytearray(self._memory_load(offset, size))

        # End execution successfully
        self.running = False
        self.success = True

    def _op_delegatecall(self) -> None:
        """Implement DELEGATECALL operation"""
        gas = int.from_bytes(self._stack_pop(), byteorder="big")
        addr = self._stack_pop().hex()
        addr = "0x" + addr[-40:]  # Take last 20 bytes for address
        args_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        args_size = int.from_bytes(self._stack_pop(), byteorder="big")
        ret_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        ret_size = int.from_bytes(self._stack_pop(), byteorder="big")

        # In a real implementation, this would delegatecall another contract
        # For our emulation, we'll just push success and set empty return data
        self.state.returndata = bytearray()
        self._stack_push((1).to_bytes(32, byteorder="big"))

    def _op_create2(self) -> None:
        """Implement CREATE2 operation"""
        value = int.from_bytes(self._stack_pop(), byteorder="big")
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")
        salt = self._stack_pop()

        # In a real implementation, this would create a new contract using CREATE2
        # For our emulation, we'll just push a dummy address
        self._stack_push(bytes(32))

    def _op_staticcall(self) -> None:
        """Implement STATICCALL operation"""
        gas = int.from_bytes(self._stack_pop(), byteorder="big")
        addr = self._stack_pop().hex()
        addr = "0x" + addr[-40:]  # Take last 20 bytes for address
        args_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        args_size = int.from_bytes(self._stack_pop(), byteorder="big")
        ret_offset = int.from_bytes(self._stack_pop(), byteorder="big")
        ret_size = int.from_bytes(self._stack_pop(), byteorder="big")

        # In a real implementation, this would staticcall another contract
        # For our emulation, we'll just push success and set empty return data
        self.state.returndata = bytearray()
        self._stack_push((1).to_bytes(32, byteorder="big"))

    def _op_revert(self) -> None:
        """Implement REVERT operation"""
        offset = int.from_bytes(self._stack_pop(), byteorder="big")
        size = int.from_bytes(self._stack_pop(), byteorder="big")

        # Extract revert data from memory
        self.state.returndata = bytearray(self._memory_load(offset, size))

        # End execution with revert
        self.running = False
        self.success = False
        self.error = "Execution reverted"

    def _op_selfdestruct(self) -> None:
        """Implement SELFDESTRUCT operation"""
        beneficiary = self._stack_pop().hex()
        beneficiary = "0x" + beneficiary[-40:]  # Take last 20 bytes for address

        # In a real implementation, this would selfdestruct the contract
        # For our emulation, we'll just end execution
        self.running = False
        self.success = True

    async def execute_step(self, tracer: Optional[EVMTracer] = None) -> bool:
        """
        Execute a single step of the EVM

        Args:
            tracer: Optional tracer to collect execution information

        Returns:
            True if execution should continue, False otherwise

        Raises:
            EVMEmulationException: If an error occurs during execution
        """
        if not self.running:
            return False

        # Check if PC is valid
        if self.state.pc >= len(self.code):
            # End of code without STOP/RETURN/REVERT/SELFDESTRUCT
            # We'll treat this as successful completion
            self.running = False
            self.success = True
            return False

        # Get current opcode
        opcode = self.code[self.state.pc]
        opcode_name = self._get_opcode_name(opcode)

        # Trace opcode execution
        if tracer:
            # Convert stack to hex strings for tracing
            stack_hex = [f"0x{item.hex()}" for item in self.state.stack]
            gas_used = self.state.gas_used
            tracer.trace_opcode(self.state.pc, opcode_name, gas_used, stack_hex)

        # Consume gas
        gas_cost = self._get_gas_cost(opcode)
        self._consume_gas(gas_cost)

        # Check for breakpoint
        if self.state.pc in self.breakpoints:
            # In a real debugger, we would pause execution here
            pass

        # Execute opcode
        increment_pc = True

        try:
            # Handle PUSH operations (0x60-0x7F)
            if 0x60 <= opcode <= 0x7F:
                push_bytes = opcode - 0x5F
                self._op_push_n(push_bytes)

            # Handle DUP operations (0x80-0x8F)
            elif 0x80 <= opcode <= 0x8F:
                dup_position = opcode - 0x7F
                self._op_dup_n(dup_position)

            # Handle SWAP operations (0x90-0x9F)
            elif 0x90 <= opcode <= 0x9F:
                swap_position = opcode - 0x8F
                self._op_swap_n(swap_position)

            # Handle other operations
            elif opcode in self.opcode_handlers:
                result = self.opcode_handlers[opcode]()
                if result is False:
                    increment_pc = False

            else:
                # Unknown opcode
                raise EVMEmulationException(f"Unknown opcode: {hex(opcode)}")

        except EVMEmulationException as e:
            if tracer:
                tracer.trace_error(
                    self.state.address, opcode_name, str(e), self.state.pc, self.state.gas_used
                )
            self.running = False
            self.success = False
            self.error = str(e)
            return False

        # Increment PC if needed
        if increment_pc:
            self.state.pc += 1

        return self.running

    async def load_bytecode(self, bytecode: Union[str, bytes, bytearray]) -> bool:
        """
        Load bytecode into the emulator

        Args:
            bytecode: Contract bytecode (hex string or bytes)

        Returns:
            True if successful, False otherwise
        """
        try:
            if isinstance(bytecode, str):
                # Strip '0x' prefix if present
                if bytecode.startswith("0x"):
                    bytecode = bytecode[2:]
                self.code = bytearray.fromhex(bytecode)
            else:
                self.code = bytearray(bytecode)

            # Scan for valid jump destinations
            await self.scan_jumpdests()

            return True
        except Exception as e:
            self.logger.error(f"Failed to load bytecode: {e}")
            return False

    async def set_account_state(self, address: str, state: Dict[str, Any]) -> bool:
        """
        Set the state of an account

        Args:
            address: Account address (hex string with 0x prefix)
            state: Account state (balance, code, storage)

        Returns:
            True if successful, False otherwise
        """
        try:
            self.state.accounts[address] = state
            return True
        except Exception as e:
            self.logger.error(f"Failed to set account state: {e}")
            return False

    async def set_balance(self, address: str, balance: int) -> bool:
        """
        Set the balance of an account

        Args:
            address: Account address (hex string with 0x prefix)
            balance: Account balance (in wei)

        Returns:
            True if successful, False otherwise
        """
        try:
            if address not in self.state.accounts:
                self.state.accounts[address] = {
                    "balance": balance,
                    "code": bytearray(),
                    "storage": {},
                }
            else:
                self.state.accounts[address]["balance"] = balance
            return True
        except Exception as e:
            self.logger.error(f"Failed to set balance: {e}")
            return False

    async def set_storage(self, address: str, storage: Dict[str, str]) -> bool:
        """
        Set the storage of an account

        Args:
            address: Account address (hex string with 0x prefix)
            storage: Account storage (mapping of slots to values)

        Returns:
            True if successful, False otherwise
        """
        try:
            if address not in self.state.accounts:
                self.state.accounts[address] = {
                    "balance": 0,
                    "code": bytearray(),
                    "storage": storage,
                }
            else:
                self.state.accounts[address]["storage"] = storage
            return True
        except Exception as e:
            self.logger.error(f"Failed to set storage: {e}")
            return False

    async def set_block_context(self, block: Dict[str, Any]) -> bool:
        """
        Set the block context for execution

        Args:
            block: Block context (number, timestamp, coinbase, etc.)

        Returns:
            True if successful, False otherwise
        """
        try:
            # Update block context
            for key, value in block.items():
                if key in self.state.block:
                    self.state.block[key] = value
            return True
        except Exception as e:
            self.logger.error(f"Failed to set block context: {e}")
            return False

    async def reset(self) -> None:
        """
        Reset the emulator state
        """
        self.state = EVMState()
        self.code = bytearray()
        self.jumpdests = set()
        self.running = False
        self.success = False
        self.error = None
        self.breakpoints = {}

    async def setup_execution(
        self,
        contract_address: str,
        caller: str,
        calldata: Union[str, bytes, bytearray],
        value: int = 0,
    ):
        """
        Setup for contract execution

        Args:
            contract_address: Address of the contract to execute
            caller: Address of the caller
            calldata: Call data (hex string or bytes)
            value: Value sent with the call (in wei)

        Returns:
            True if successful, False otherwise
        """
        try:
            # Setup call context
            self.state.address = contract_address
            self.state.caller = caller
            self.state.callvalue = value

            # Setup call data
            if isinstance(calldata, str):
                # Strip '0x' prefix if present
                if calldata.startswith("0x"):
                    calldata = calldata[2:]
                self.state.calldata = bytearray.fromhex(calldata)
            else:
                self.state.calldata = bytearray(calldata)

            # Reset execution state
            self.state.pc = 0
            self.state.stack = []
            self.state.memory = bytearray()

            # Load contract storage
            if contract_address in self.state.accounts:
                self.state.storage = self.state.accounts[contract_address].get("storage", {})
            else:
                self.state.storage = {}

            # Reset execution control
            self.running = True
            self.success = False
            self.error = None

            return True
        except Exception as e:
            self.logger.error(f"Failed to setup execution: {e}")
            return False

    async def execute_transaction(
        self, tx_data: Dict[str, Any], tracer: Optional[EVMTracer] = None
    ):
        """
        Execute a transaction

        Args:
            tx_data: Transaction data (from, to, data, value, etc.)
            tracer: Optional tracer to collect execution information

        Returns:
            Execution result
        """
        try:
            # Start tracing if tracer is provided
            if tracer:
                tracer.start_tracing()

            # Extract transaction data
            from_address = tx_data.get("from", "0x0000000000000000000000000000000000000000")
            to_address = tx_data.get("to")
            data = tx_data.get("data", "0x")
            value = tx_data.get("value", 0)
            gas_limit = tx_data.get("gas", 10000000)

            # Update gas limit
            self.state.gas_limit = gas_limit
            self.state.gas_used = 0

            # Trace call if tracer is provided
            if tracer:
                tracer.trace_call(from_address, to_address, value, gas_limit, data)

            # If no "to" address, this is a contract creation
            if not to_address:
                # Contract creation not implemented in this simplified version
                raise EVMEmulationException("Contract creation not implemented")

            # Setup execution
            await self.reset()
            # Load code from account state
            if to_address in self.state.accounts and "code" in self.state.accounts[to_address]:
                code = self.state.accounts[to_address]["code"]
            else:
                # Check if this is a precompiled contract
                if to_address.lower() in PRECOMPILED_CONTRACTS:
                    # Precompiled contracts not fully implemented in this simplified version
                    if tracer:
                        tracer.trace_return(to_address, 0, "0x")
                        tracer.stop_tracing()
                    return {
                        "success": True,
                        "gas_used": 0,
                        "return_data": "",
                        "trace": tracer.get_execution_trace() if tracer else [],
                    }
                raise EVMEmulationException(f"Contract not found at {to_address}")

            # Load bytecode
            await self.load_bytecode(code)

            # Setup execution context
            await self.setup_execution(to_address, from_address, data, value)

            # Execute until completion or error
            while self.running:
                try:
                    await self.execute_step(tracer)
                except EVMEmulationException as e:
                    if tracer:
                        tracer.trace_error(
                            to_address, "UNKNOWN", str(e), self.state.pc, self.state.gas_used
                        )
                    self.success = False
                    self.error = str(e)
                    break

            # Trace return if tracer is provided
            if tracer:
                return_data_hex = (
                    f"0x{self.state.returndata.hex()}" if self.state.returndata else "0x"
                )
                if self.success:
                    tracer.trace_return(to_address, self.state.gas_used, return_data_hex)
                else:
                    tracer.trace_error(
                        to_address,
                        "UNKNOWN",
                        self.error or "Unknown error",
                        self.state.pc,
                        self.state.gas_used,
                    )
                tracer.stop_tracing()

            # Prepare result
            result = {
                "success": self.success,
                "gas_used": self.state.gas_used,
                "return_data": (
                    f"0x{self.state.returndata.hex()}" if self.state.returndata else "0x"
                ),
            }

            if not self.success:
                result["error"] = self.error or "Unknown error"

            if tracer:
                result["trace"] = tracer.get_execution_trace()
                result["storage_access"] = tracer.get_storage_access()
                result["call_hierarchy"] = tracer.get_call_hierarchy()
                result["errors"] = tracer.get_errors()
                result["statistics"] = tracer.get_statistics()
                result["summary"] = tracer.get_trace_summary()

            return result

        except Exception as e:
            if tracer:
                tracer.stop_tracing()
            self.logger.error(f"Transaction execution failed: {e}")
            return {"success": False, "error": str(e)}

    async def setup_debugger(self, breakpoints: Dict[int, str] = None) -> bool:
        """
        Setup debugging environment

        Args:
            breakpoints: Dictionary mapping program counters to descriptions

        Returns:
            True if successful, False otherwise
        """
        try:
            if breakpoints:
                self.breakpoints = breakpoints
            return True
        except Exception as e:
            self.logger.error(f"Failed to setup debugger: {e}")
            return False

    async def debug_resume(self, tracer: Optional[EVMTracer] = None) -> Any:
        """
        Resume execution until next breakpoint or completion

        Args:
            tracer: Optional tracer to collect execution information

        Returns:
            Execution result
        """
        try:
            while self.running:
                hit_breakpoint = False

                # Check if we're at a breakpoint
                if self.state.pc in self.breakpoints:
                    hit_breakpoint = True
                    break

                # Execute a step
                await self.execute_step(tracer)

            return {
                "success": self.success,
                "running": self.running,
                "hit_breakpoint": hit_breakpoint,
                "pc": self.state.pc,
                "gas_used": self.state.gas_used,
            }
        except EVMEmulationException as e:
            if tracer:
                tracer.trace_error(
                    self.state.address, "UNKNOWN", str(e), self.state.pc, self.state.gas_used
                )
            return {"success": False, "error": str(e)}

    async def debug_step(self, tracer: Optional[EVMTracer] = None) -> Any:
        """
        Execute a single step

        Args:
            tracer: Optional tracer to collect execution information

        Returns:
            Step execution result
        """
        try:
            await self.execute_step(tracer)

            return {
                "success": True,
                "running": self.running,
                "pc": self.state.pc,
                "opcode": self._get_opcode_name(
                    self.code[self.state.pc] if self.state.pc < len(self.code) else 0
                ),
                "stack": [f"0x{item.hex()}" for item in self.state.stack],
                "memory_size": len(self.state.memory),
                "gas_used": self.state.gas_used,
            }
        except EVMEmulationException as e:
            if tracer:
                tracer.trace_error(
                    self.state.address, "UNKNOWN", str(e), self.state.pc, self.state.gas_used
                )
            return {"success": False, "error": str(e)}

    async def debug_set_breakpoint(self, pc: int, description: str = "") -> bool:
        """
        Set a breakpoint

        Args:
            pc: Program counter
            description: Optional description

        Returns:
            True if successful, False otherwise
        """
        try:
            self.breakpoints[pc] = description
            return True
        except Exception as e:
            self.logger.error(f"Failed to set breakpoint: {e}")
            return False

    async def debug_clear_breakpoint(self, pc: int) -> bool:
        """
        Clear a breakpoint

        Args:
            pc: Program counter

        Returns:
            True if successful, False otherwise
        """
        try:
            if pc in self.breakpoints:
                del self.breakpoints[pc]
            return True
        except Exception as e:
            self.logger.error(f"Failed to clear breakpoint: {e}")
            return False

    async def debug_get_state(self) -> Any:
        """
        Get current emulation state

        Returns:
            Current state
        """
        return {
            "running": self.running,
            "success": self.success,
            "error": self.error,
            "pc": self.state.pc,
            "stack": [f"0x{item.hex()}" for item in self.state.stack],
            "memory_size": len(self.state.memory),
            "gas_used": self.state.gas_used,
            "gas_limit": self.state.gas_limit,
            "return_data": f"0x{self.state.returndata.hex()}" if self.state.returndata else "0x",
        }
