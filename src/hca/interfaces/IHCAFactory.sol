// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

// NOTE: Defined locally (mirrors ens-contracts-v2's `IHCAFactory`) so the HCA account
// implementation does not import from ens-contracts-v2, avoiding a cyclical dependency
// between the two repos.

/// @title IHCAFactory
/// @notice Minimal view interface the HCA account uses to authorize upgrades against the
/// factory's currently-registered implementation.
/// @dev Interface selector: `0xeeda186e`
interface IHCAFactory {
    function getImplementation() external view returns (address);

    function getAccountOwner(address hca) external view returns (address);
}
