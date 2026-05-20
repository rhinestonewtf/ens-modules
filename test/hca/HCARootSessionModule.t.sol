// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import { Test } from "forge-std/Test.sol";
import { PackedUserOperation } from "modulekit/external/ERC4337.sol";
import { ERC7579ValidatorBase } from "modulekit/Modules.sol";
import { ECDSA } from "solady/utils/ECDSA.sol";

import { HCARootSessionModule } from "src/hca-module/HCARootSessionModule.sol";
import { OwnableValidator } from "src/hca-module/base/OwnableValidator.sol";

contract HCARootSessionModuleTest is Test {
    HCARootSessionModule internal validator;

    uint256 internal rootPk = 1;
    uint256 internal sessionPk = 2;
    uint256 internal attackerPk = 3;

    address internal rootOwner;
    address internal sessionOwner;
    address internal attacker;
    address internal account = address(0xA11CE);

    function setUp() public {
        vm.warp(1_700_000_000);

        validator = new HCARootSessionModule();
        rootOwner = vm.addr(rootPk);
        sessionOwner = vm.addr(sessionPk);
        attacker = vm.addr(attackerPk);
    }

    function _owner(address owner, uint48 expiration) internal pure returns (OwnableValidator.Owner memory) {
        return OwnableValidator.Owner({ addr: owner, expiration: expiration });
    }

    function _sign(uint256 privateKey, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(privateKey, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signUserOpHash(uint256 privateKey, bytes32 userOpHash) internal pure returns (bytes memory) {
        return _sign(privateKey, ECDSA.toEthSignedMessageHash(userOpHash));
    }

    function _emptyUserOp() internal pure returns (PackedUserOperation memory) {
        return PackedUserOperation({
            sender: address(0),
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: ""
        });
    }

    function _rootOnlyConfig() internal view returns (HCARootSessionModule.BootstrapConfig memory config) {
        config.rootOwner = rootOwner;
        config.threshold = 1;
        config.owners = new OwnableValidator.Owner[](1);
        config.owners[0] = _owner(rootOwner, type(uint48).max);
    }

    function _rootAndSessionConfig(uint48 deadline) internal view returns (HCARootSessionModule.BootstrapConfig memory config) {
        config.rootOwner = rootOwner;
        config.threshold = 1;
        config.owners = new OwnableValidator.Owner[](2);
        config.owners[0] = _owner(rootOwner, type(uint48).max);
        config.owners[1] = _owner(sessionOwner, uint48(block.timestamp + 1 days));
        config.deadline = deadline;
    }

    function _install(HCARootSessionModule.BootstrapConfig memory config) internal {
        vm.prank(account);
        validator.onInstall(abi.encode(config));
    }

    function _signBootstrapConfig(HCARootSessionModule.BootstrapConfig memory config, uint256 nonce) internal view returns (bytes memory) {
        bytes32 digest = validator.hashBootstrapAuthorization(account, rootOwner, config.threshold, config.owners, nonce, config.deadline);
        return _sign(rootPk, digest);
    }

    function test_OnInstallRootOnlySetsCanonicalRootOwner() public {
        HCARootSessionModule.BootstrapConfig memory config = _rootOnlyConfig();

        _install(config);

        assertEq(validator.rootOwnerOf(account), rootOwner);
        assertEq(validator.authorizationNonces(account), 0);
        assertTrue(validator.isOwner(account, rootOwner));
        assertEq(validator.getOwnerExpiration(account, rootOwner), type(uint48).max);
    }

    function test_GetOwnerFromInitDataReturnsRootOwner() public view {
        HCARootSessionModule.BootstrapConfig memory config = _rootOnlyConfig();

        assertEq(validator.getOwnerFromInitData(abi.encode(config)), rootOwner);
    }

    function test_OnInstallWithSessionRequiresRootAuthorization() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);

        vm.expectRevert(abi.encodeWithSelector(HCARootSessionModule.InvalidRootAuthorization.selector, address(0), rootOwner));
        _install(config);
    }

    function test_OnInstallWithRootAuthorizedSessionSetsSessionOwner() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        config.signature = _signBootstrapConfig(config, 0);

        _install(config);

        assertEq(validator.rootOwnerOf(account), rootOwner);
        assertEq(validator.authorizationNonces(account), 1);
        assertTrue(validator.isOwner(account, sessionOwner));
        assertEq(validator.getOwnerExpiration(account, sessionOwner), uint48(block.timestamp + 1 days));
    }

    function test_OnInstallRejectsAttackerAuthorizedVictimRootSession() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        bytes32 digest = validator.hashBootstrapAuthorization(account, rootOwner, config.threshold, config.owners, 0, deadline);
        config.signature = _sign(attackerPk, digest);

        vm.expectRevert(abi.encodeWithSelector(HCARootSessionModule.InvalidRootAuthorization.selector, attacker, rootOwner));
        _install(config);
    }

    function test_OnInstallRejectsAuthorizationForDifferentAccount() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        config.signature = _signBootstrapConfig(config, 0);

        vm.expectPartialRevert(HCARootSessionModule.InvalidRootAuthorization.selector);
        vm.prank(makeAddr("otherAccount"));
        validator.onInstall(abi.encode(config));
    }

    function test_OnInstallRejectsExpiredAuthorization() public {
        uint48 deadline = uint48(block.timestamp - 1);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        config.signature = _signBootstrapConfig(config, 0);

        vm.expectRevert(abi.encodeWithSelector(HCARootSessionModule.AuthorizationExpired.selector, deadline, block.timestamp));
        _install(config);
    }

    function test_OnInstallRejectsPermanentSessionOwner() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        config.owners[1] = _owner(sessionOwner, type(uint48).max);

        vm.expectRevert(abi.encodeWithSelector(HCARootSessionModule.SessionOwnerMustExpire.selector, sessionOwner));
        _install(config);
    }

    function test_OnUninstallClearsRootOwnerAndNonce() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        config.signature = _signBootstrapConfig(config, 0);
        _install(config);

        vm.prank(account);
        validator.onUninstall("");

        assertEq(validator.rootOwnerOf(account), address(0));
        assertEq(validator.authorizationNonces(account), 0);
        assertFalse(validator.isInitialized(account));
        assertEq(validator.getOwners(account).length, 0);
    }

    function test_DirectUpdateConfigRequiresRootAuthorization() public {
        _install(_rootOnlyConfig());

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](0);
        address[] memory ownersToRemove = new address[](0);

        vm.expectRevert(HCARootSessionModule.RootAuthorizationRequired.selector);
        vm.prank(account);
        validator.updateConfig(1, ownersToAdd, ownersToRemove);
    }

    function test_DirectUpdateOwnerExpirationRequiresRootAuthorization() public {
        _install(_rootOnlyConfig());

        vm.expectRevert(HCARootSessionModule.RootAuthorizationRequired.selector);
        vm.prank(account);
        validator.updateOwnerExpiration(rootOwner, uint48(block.timestamp + 1 days));
    }

    function test_UpdateConfigWithRootAuthorizationAddsSessionOwner() public {
        _install(_rootOnlyConfig());

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](1);
        ownersToAdd[0] = _owner(sessionOwner, uint48(block.timestamp + 1 days));
        address[] memory ownersToRemove = new address[](0);
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes32 digest = validator.hashConfigAuthorization(account, rootOwner, 1, ownersToAdd, ownersToRemove, 0, deadline);

        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, ownersToAdd, ownersToRemove, deadline, _sign(rootPk, digest));

        assertEq(validator.authorizationNonces(account), 1);
        assertTrue(validator.isOwner(account, sessionOwner));
    }

    function test_UpdateConfigRejectsExpiredAuthorization() public {
        _install(_rootOnlyConfig());

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](0);
        address[] memory ownersToRemove = new address[](0);
        uint48 deadline = uint48(block.timestamp - 1);
        bytes32 digest = validator.hashConfigAuthorization(account, rootOwner, 1, ownersToAdd, ownersToRemove, 0, deadline);

        vm.expectRevert(abi.encodeWithSelector(HCARootSessionModule.AuthorizationExpired.selector, deadline, block.timestamp));
        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, ownersToAdd, ownersToRemove, deadline, _sign(rootPk, digest));
    }

    function test_UpdateConfigRejectsReplayedAuthorization() public {
        _install(_rootOnlyConfig());

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](0);
        address[] memory ownersToRemove = new address[](0);
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes memory signature =
            _sign(rootPk, validator.hashConfigAuthorization(account, rootOwner, 1, ownersToAdd, ownersToRemove, 0, deadline));

        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, ownersToAdd, ownersToRemove, deadline, signature);

        vm.expectPartialRevert(HCARootSessionModule.InvalidRootAuthorization.selector);
        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, ownersToAdd, ownersToRemove, deadline, signature);
    }

    function test_UpdateConfigRejectsSessionSignedConfigMutation() public {
        _install(_rootOnlyConfig());

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](1);
        ownersToAdd[0] = _owner(sessionOwner, uint48(block.timestamp + 1 days));
        address[] memory ownersToRemove = new address[](0);
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes32 digest = validator.hashConfigAuthorization(account, rootOwner, 1, ownersToAdd, ownersToRemove, 0, deadline);

        vm.expectRevert(abi.encodeWithSelector(HCARootSessionModule.InvalidRootAuthorization.selector, sessionOwner, rootOwner));
        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, ownersToAdd, ownersToRemove, deadline, _sign(sessionPk, digest));
    }

    function test_UpdateConfigAuthorizationBindsOwnersToAdd() public {
        _install(_rootOnlyConfig());

        OwnableValidator.Owner[] memory signedOwnersToAdd = new OwnableValidator.Owner[](1);
        signedOwnersToAdd[0] = _owner(sessionOwner, uint48(block.timestamp + 1 days));
        OwnableValidator.Owner[] memory submittedOwnersToAdd = new OwnableValidator.Owner[](1);
        submittedOwnersToAdd[0] = _owner(attacker, uint48(block.timestamp + 1 days));
        address[] memory ownersToRemove = new address[](0);
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes32 digest = validator.hashConfigAuthorization(account, rootOwner, 1, signedOwnersToAdd, ownersToRemove, 0, deadline);

        vm.expectPartialRevert(HCARootSessionModule.InvalidRootAuthorization.selector);
        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, submittedOwnersToAdd, ownersToRemove, deadline, _sign(rootPk, digest));
    }

    function test_UpdateConfigAuthorizationBindsThreshold() public {
        _install(_rootOnlyConfig());

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](1);
        ownersToAdd[0] = _owner(sessionOwner, uint48(block.timestamp + 1 days));
        address[] memory ownersToRemove = new address[](0);
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes32 digest = validator.hashConfigAuthorization(account, rootOwner, 1, ownersToAdd, ownersToRemove, 0, deadline);

        vm.expectPartialRevert(HCARootSessionModule.InvalidRootAuthorization.selector);
        vm.prank(account);
        validator.updateConfigWithRootAuthorization(2, ownersToAdd, ownersToRemove, deadline, _sign(rootPk, digest));
    }

    function test_UpdateConfigAuthorizationBindsOwnersToRemove() public {
        uint48 bootstrapDeadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(bootstrapDeadline);
        config.signature = _signBootstrapConfig(config, 0);
        _install(config);

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](0);
        address[] memory signedOwnersToRemove = new address[](0);
        address[] memory submittedOwnersToRemove = new address[](1);
        submittedOwnersToRemove[0] = sessionOwner;
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes32 digest = validator.hashConfigAuthorization(account, rootOwner, 1, ownersToAdd, signedOwnersToRemove, 1, deadline);

        vm.expectPartialRevert(HCARootSessionModule.InvalidRootAuthorization.selector);
        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, ownersToAdd, submittedOwnersToRemove, deadline, _sign(rootPk, digest));
    }

    function test_UpdateConfigCannotRemoveCanonicalRootOwner() public {
        uint48 bootstrapDeadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(bootstrapDeadline);
        config.signature = _signBootstrapConfig(config, 0);
        _install(config);

        OwnableValidator.Owner[] memory ownersToAdd = new OwnableValidator.Owner[](0);
        address[] memory ownersToRemove = new address[](1);
        ownersToRemove[0] = rootOwner;
        uint48 deadline = uint48(block.timestamp + 1 days);
        bytes32 digest = validator.hashConfigAuthorization(account, rootOwner, 1, ownersToAdd, ownersToRemove, 1, deadline);

        vm.expectRevert(abi.encodeWithSelector(HCARootSessionModule.RootOwnerMustBeConfigured.selector, rootOwner));
        vm.prank(account);
        validator.updateConfigWithRootAuthorization(1, ownersToAdd, ownersToRemove, deadline, _sign(rootPk, digest));
    }

    function test_SessionOwnerCanValidateUserOpsAfterRootAuthorizedInstall() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        config.signature = _signBootstrapConfig(config, 0);
        _install(config);

        PackedUserOperation memory userOp = _emptyUserOp();
        userOp.sender = account;
        bytes32 userOpHash = keccak256("userOpHash");
        userOp.signature = _signUserOpHash(sessionPk, userOpHash);

        ERC7579ValidatorBase.ValidationData validationData = validator.validateUserOp(userOp, userOpHash);
        assertEq(ERC7579ValidatorBase.ValidationData.unwrap(validationData), 0);
    }

    function test_ExpiredSessionOwnerCannotValidateUserOps() public {
        uint48 deadline = uint48(block.timestamp + 1 days);
        HCARootSessionModule.BootstrapConfig memory config = _rootAndSessionConfig(deadline);
        config.signature = _signBootstrapConfig(config, 0);
        _install(config);

        vm.warp(block.timestamp + 2 days);

        PackedUserOperation memory userOp = _emptyUserOp();
        userOp.sender = account;
        bytes32 userOpHash = keccak256("userOpHash");
        userOp.signature = _signUserOpHash(sessionPk, userOpHash);

        ERC7579ValidatorBase.ValidationData validationData = validator.validateUserOp(userOp, userOpHash);
        assertEq(ERC7579ValidatorBase.ValidationData.unwrap(validationData), 1);
    }
}
