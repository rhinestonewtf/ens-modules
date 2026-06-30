// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/// @title IHCA - Hidden Contract Account interface
/// @notice The mandatory external surface of a Hidden Contract Account that other contracts
/// (e.g. ENS reverse-registrar adapters) rely on. HCA implements this interface.
interface IHCA {
    /// @notice Returns whether `owner` is a current (non-expired) owner of this account.
    /// @param owner The address to check for ownership of this account.
    /// @return True if `owner` is an owner of this account and has not expired.
    function isOwner(address owner) external view returns (bool);
}
