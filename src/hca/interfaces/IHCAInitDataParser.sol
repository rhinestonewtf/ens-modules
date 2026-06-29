// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

// NOTE: Defined locally (mirrors ens-contracts-v2's `IHCAInitDataParser`) so HCAModule does
// not import from ens-contracts-v2, avoiding a cyclical dependency between the two repos.

/// @title IHCAInitDataParser
/// @notice Resolves the owning address of an HCA from its raw initialization data, letting the
/// factory derive a deterministic account address before the account is deployed.
interface IHCAInitDataParser {
    function getOwnerFromInitData(bytes calldata initData) external view returns (address hcaOwner);
}
