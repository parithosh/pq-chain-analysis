// SPDX-License-Identifier: GPL-3.0
/*
    Copyright 2021 0KIMS association.

    This file is generated with [snarkJS](https://github.com/iden3/snarkjs).

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

pragma solidity >=0.7.0 <0.9.0;

/*
    Verifier for the BLS12-381 curve.

    It uses the precompiled contracts of EIP-2537, so it only works in chains that have them.

    Points are encoded as those contracts take them. An element of the base field is 64
    bytes big endian (two words, the first one with its 16 top bytes set to zero), a G1
    point is its two coordinates (4 words) and a G2 point is x.c0, x.c1, y.c0, y.c1 (8 words).
    The point at infinity is all zeros.
*/
contract VerifierSideBWithdraw {
    // Scalar field size
    uint256 constant r    = 52435875175126190479447740508185965837690552500527637822603658699938581184513;

    // Precompiled contracts (EIP-2537)
    uint256 constant BLS12_G1ADD = 0x0b;
    uint256 constant BLS12_G1MSM = 0x0c;
    uint256 constant BLS12_PAIRING_CHECK = 0x0f;

    // Verification Key data
    // The G2 points are stored negated, so that the proof is used as it is received:
    //     e(A, B) * e(alpha, -beta) * e(vk_x, -gamma) * e(C, -delta) == 1
    uint256 constant alpha_0 = 0x000000000000000000000000000000001179ddd5c67411d6043a2fd5dba58492;
    uint256 constant alpha_1 = 0x96ff3d1ba3755304b973c227d4cf2449af6820717144e2ddfaba60d57bfee418;
    uint256 constant alpha_2 = 0x000000000000000000000000000000000e041c2bd12ff25c99d2ff15f4213b48;
    uint256 constant alpha_3 = 0x3ccb0533c9831c1435d228acb0a48ca7ab22bf5c9b8a742fc98bff738e643dae;
    uint256 constant negBeta_0 = 0x000000000000000000000000000000000be8fcfb328640e57ffa0a922cf24838;
    uint256 constant negBeta_1 = 0x3e3ecf0c942143140218134902c27dc3d35dba9d648a1d52e5e6b40e276e017a;
    uint256 constant negBeta_2 = 0x00000000000000000000000000000000073eee7f4690b992ad645c4cfb6446a3;
    uint256 constant negBeta_3 = 0x5a50d23063dd41b3e483aa19204ed010c78e2659f00f4008d94e7d6cd62f269a;
    uint256 constant negBeta_4 = 0x000000000000000000000000000000000dac8351e2598367e70bfabd2fcd0348;
    uint256 constant negBeta_5 = 0x1bb476e2b3cd8a13e5e4d2cb72c25ffdff0a43e36f329e8e80db510647b44e71;
    uint256 constant negBeta_6 = 0x0000000000000000000000000000000000a7e68a21edcf9f04a8c2891617d9e3;
    uint256 constant negBeta_7 = 0xe955616704608604311adf33fc611eb6b206b7084cad0e204946701924e0db79;
    uint256 constant negGamma_0 = 0x00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051;
    uint256 constant negGamma_1 = 0xc6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8;
    uint256 constant negGamma_2 = 0x0000000000000000000000000000000013e02b6052719f607dacd3a088274f65;
    uint256 constant negGamma_3 = 0x596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e;
    uint256 constant negGamma_4 = 0x000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bc;
    uint256 constant negGamma_5 = 0xb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa;
    uint256 constant negGamma_6 = 0x0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d;
    uint256 constant negGamma_7 = 0x993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed;
    uint256 constant negDelta_0 = 0x0000000000000000000000000000000009f8f228c9e038724354e0fb893eb00d;
    uint256 constant negDelta_1 = 0x4d0259f0c2b52bf2a8e4ac8490eb6d23ca7a36840fe8345b19b942dd2d97d09f;
    uint256 constant negDelta_2 = 0x000000000000000000000000000000000372284b82d8bc6581f70315250d246b;
    uint256 constant negDelta_3 = 0xe319043bb633ff9a5b799b7897d992dd04fe94ab2a43a0ebc49072f390d93fd2;
    uint256 constant negDelta_4 = 0x00000000000000000000000000000000005f4b169930bc66f004c206c7ef61f2;
    uint256 constant negDelta_5 = 0x48d654749c6635564975438277a9bcdb0847e382e4f4b3ddae330c52859e8af8;
    uint256 constant negDelta_6 = 0x00000000000000000000000000000000126cbc9e7bfac644b06c1c753ef8f89f;
    uint256 constant negDelta_7 = 0x931094e58705476f6ab8107d96f42b87aa2b2e3a5aaba827f477fc98e453b9ef;

    uint256 constant IC0_0 = 0x000000000000000000000000000000000a910ebf4cc9f8062b46a9a415d689f3;
    uint256 constant IC0_1 = 0xd053d6d898d27a450a1d5666efec65077b8ea6168c5cc8bb7ad9ab9a65a05fb5;
    uint256 constant IC0_2 = 0x0000000000000000000000000000000002021fa98c25bc980e4da28e5e2162c5;
    uint256 constant IC0_3 = 0x6e18f6a0ca094e2eefcfbf581457ad74dc7b5e31e1fedb5752cbcfdb4693067c;
    uint256 constant IC1_0 = 0x000000000000000000000000000000000dab13b8e62ac00be4377bd30b30040c;
    uint256 constant IC1_1 = 0x0858a41ce0d0338370dc8e492c9c1716a3e6a97dd66220f7493aa90a891da9b2;
    uint256 constant IC1_2 = 0x000000000000000000000000000000000cb455db974042d16196a7225eb35605;
    uint256 constant IC1_3 = 0xd56481e959bffbb3e231fe3440be0602e4eb634e8de0c8284741082b873b722e;
    uint256 constant IC2_0 = 0x00000000000000000000000000000000130d4ad777cf057a2244f8914a345d71;
    uint256 constant IC2_1 = 0x1b7375ac92a29cac97ecad1ddddc9945444f310ffae74d8bffbe479f2a01c4ba;
    uint256 constant IC2_2 = 0x000000000000000000000000000000000f86a3851356dbf33ad98bc1857531f9;
    uint256 constant IC2_3 = 0x38736d71f2d2dffa9eb655dcaae64fc15735e63b0ce2e5c462214e93ebf72012;
    uint256 constant IC3_0 = 0x0000000000000000000000000000000006ea904cdf4398dcb3e49055834ff5f7;
    uint256 constant IC3_1 = 0xe1aa333439f73a1a3a5416338a78115d7a7dff3e1d08c90840cef89a57e2f4ec;
    uint256 constant IC3_2 = 0x00000000000000000000000000000000111626b1f37c8b1e8ce077a098b19b51;
    uint256 constant IC3_3 = 0x42667176e5149a7e5253893f162da31eaf1f4b4b62c07b2b179645cf5ad9aefe;
    uint256 constant IC4_0 = 0x000000000000000000000000000000000c2589a22299d4c222bf82be6194cfbb;
    uint256 constant IC4_1 = 0xe72d3c7ab9a3662f5905b0e4140cd86a055a483b43e74e79e4c055d15acdbbe9;
    uint256 constant IC4_2 = 0x000000000000000000000000000000001282a737fd3542b94b2a0266061016b1;
    uint256 constant IC4_3 = 0x86cfd8613b5d0dcba1fab86f72a8ba21a8065cf67425a5c7f12fcb9d6cc4e9f9;
    uint256 constant IC5_0 = 0x00000000000000000000000000000000120e53ed4a078a6d0dd47cca7ce4fd20;
    uint256 constant IC5_1 = 0x9fba2b874d14f71c8590b8781cf40e3280b03142da0f620c0ca1ecd061bf0dea;
    uint256 constant IC5_2 = 0x00000000000000000000000000000000073ce2ba45e23f412789b44b62a0fce6;
    uint256 constant IC5_3 = 0xd32753f1de00d1871073ba399c01e33db20458c385771cb320c586b824aaeab1;
    uint256 constant IC6_0 = 0x0000000000000000000000000000000000901ce018e086cd7614e8ae9fd8d565;
    uint256 constant IC6_1 = 0xf44fb3d3552985e29418e4af0ade492c6a97a9603d38684c5ef3b2a75686b6ab;
    uint256 constant IC6_2 = 0x0000000000000000000000000000000015b53d99ec99bef7b732ed43a9fdd922;
    uint256 constant IC6_3 = 0xbd7f4a38caaa4db1cd7292a2aea0aa6df34803892074e28c950d0e142331fc8a;
    uint256 constant IC7_0 = 0x0000000000000000000000000000000008b4a8ff3033b91d6fe85b8083e563aa;
    uint256 constant IC7_1 = 0x1ec1002602a9ce01cbb4ff6ffb55397e84bfb6d378c67f8fc4729115a1e2e353;
    uint256 constant IC7_2 = 0x000000000000000000000000000000000be13e3d801bc5edafb8923380687e7c;
    uint256 constant IC7_3 = 0x4f8f363cdbbebf9ad7b854a38c53f8cfd0d9f5063785e40569c11cfbe5036f92;
    uint256 constant IC8_0 = 0x000000000000000000000000000000000b0522db5d99096984074739265db86d;
    uint256 constant IC8_1 = 0x961fa6dab6f5395016ab6b9868db0c0a3aa04033d8bf22d058c7e51f5289316e;
    uint256 constant IC8_2 = 0x00000000000000000000000000000000007176b48e8592b822f20cb37c8203ae;
    uint256 constant IC8_3 = 0x105f3cef5a9cb9d76b825067e41bd747eca392ccacb41ee8451a099e1c3c7f51;
    uint256 constant IC9_0 = 0x00000000000000000000000000000000022af245e99b01af7dfa50e01cc61552;
    uint256 constant IC9_1 = 0xfc9171400138896fa5d8803eb0020d034d927b5a9f70f565757aafd4cb252a42;
    uint256 constant IC9_2 = 0x000000000000000000000000000000000ae66702ccf3b800b210cddf2a6d2a9a;
    uint256 constant IC9_3 = 0x5869c1bfcb05112dcf1caa6851a2acf6a8a4155c77a2ca63317e1474fc661651;
    uint256 constant IC10_0 = 0x0000000000000000000000000000000014c51457c2d4506c50bb2ac484bc2f0b;
    uint256 constant IC10_1 = 0x266d5077fc72ffb1d08effde6ca7ad73a4f6a99b9903c5bba05f109cad194d0b;
    uint256 constant IC10_2 = 0x00000000000000000000000000000000020792a30ee2a2aeca6f6e36ea0a99b2;
    uint256 constant IC10_3 = 0xef15c4c7bb8f11fe347d7b6c3b38ec7f93d5c9f9d41630cc24139b5b98a4a9cb;
    uint256 constant IC11_0 = 0x000000000000000000000000000000000c184351797515f3271dd1e2f984c26a;
    uint256 constant IC11_1 = 0xb3dbddd0120eeb07ffe719acb2eea92ef5958df778d1319b5b3a142032591775;
    uint256 constant IC11_2 = 0x000000000000000000000000000000000d774dc5b519873abc2f1f8a2529cfd8;
    uint256 constant IC11_3 = 0xc7983d06c2d1ce2fe04fcdacdce45122fe748bff88905706575c2ff73b036e86;

    // Memory data
    uint32 constant pPairing = 0;       // 4 pairs (G1, G2): 4 * 384 bytes
    uint32 constant pMsm = 1536;        // Buffer to compute vk_x: 1760 bytes

    uint32 constant pLastMem = 3296;

    function verifyProof(uint256[4] calldata _pA, uint256[8] calldata _pB, uint256[4] calldata _pC, uint256[11] calldata _pubSignals) external view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            // Calls a precompiled contract that must return outLen bytes.
            // The points received are validated by the precompiled contracts: the call
            // fails if a coordinate is not in the base field or a point is not in the curve.
            // G1MSM and PAIRING_CHECK also fail if a point is not in the right subgroup.
            // The length of the returned data is checked because, in a chain without these
            // precompiled contracts, the call succeeds and returns nothing.
            function callPrecompile(addr, pIn, inLen, pOut, outLen) {
                let success := staticcall(sub(gas(), 2000), addr, pIn, inLen, pOut, outLen)

                if iszero(and(success, eq(returndatasize(), outLen))) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(_pPairing, 768)

                // Compute the linear combination vk_x = IC0 + sum(pubSignals[i] * IC[i+1])
                let _pMsm := add(pMem, pMsm)

                mstore(add(_pMsm, 0), IC1_0)
                mstore(add(_pMsm, 32), IC1_1)
                mstore(add(_pMsm, 64), IC1_2)
                mstore(add(_pMsm, 96), IC1_3)
                mstore(add(_pMsm, 128), calldataload(add(pubSignals, 0)))

                mstore(add(_pMsm, 160), IC2_0)
                mstore(add(_pMsm, 192), IC2_1)
                mstore(add(_pMsm, 224), IC2_2)
                mstore(add(_pMsm, 256), IC2_3)
                mstore(add(_pMsm, 288), calldataload(add(pubSignals, 32)))

                mstore(add(_pMsm, 320), IC3_0)
                mstore(add(_pMsm, 352), IC3_1)
                mstore(add(_pMsm, 384), IC3_2)
                mstore(add(_pMsm, 416), IC3_3)
                mstore(add(_pMsm, 448), calldataload(add(pubSignals, 64)))

                mstore(add(_pMsm, 480), IC4_0)
                mstore(add(_pMsm, 512), IC4_1)
                mstore(add(_pMsm, 544), IC4_2)
                mstore(add(_pMsm, 576), IC4_3)
                mstore(add(_pMsm, 608), calldataload(add(pubSignals, 96)))

                mstore(add(_pMsm, 640), IC5_0)
                mstore(add(_pMsm, 672), IC5_1)
                mstore(add(_pMsm, 704), IC5_2)
                mstore(add(_pMsm, 736), IC5_3)
                mstore(add(_pMsm, 768), calldataload(add(pubSignals, 128)))

                mstore(add(_pMsm, 800), IC6_0)
                mstore(add(_pMsm, 832), IC6_1)
                mstore(add(_pMsm, 864), IC6_2)
                mstore(add(_pMsm, 896), IC6_3)
                mstore(add(_pMsm, 928), calldataload(add(pubSignals, 160)))

                mstore(add(_pMsm, 960), IC7_0)
                mstore(add(_pMsm, 992), IC7_1)
                mstore(add(_pMsm, 1024), IC7_2)
                mstore(add(_pMsm, 1056), IC7_3)
                mstore(add(_pMsm, 1088), calldataload(add(pubSignals, 192)))

                mstore(add(_pMsm, 1120), IC8_0)
                mstore(add(_pMsm, 1152), IC8_1)
                mstore(add(_pMsm, 1184), IC8_2)
                mstore(add(_pMsm, 1216), IC8_3)
                mstore(add(_pMsm, 1248), calldataload(add(pubSignals, 224)))

                mstore(add(_pMsm, 1280), IC9_0)
                mstore(add(_pMsm, 1312), IC9_1)
                mstore(add(_pMsm, 1344), IC9_2)
                mstore(add(_pMsm, 1376), IC9_3)
                mstore(add(_pMsm, 1408), calldataload(add(pubSignals, 256)))

                mstore(add(_pMsm, 1440), IC10_0)
                mstore(add(_pMsm, 1472), IC10_1)
                mstore(add(_pMsm, 1504), IC10_2)
                mstore(add(_pMsm, 1536), IC10_3)
                mstore(add(_pMsm, 1568), calldataload(add(pubSignals, 288)))

                mstore(add(_pMsm, 1600), IC11_0)
                mstore(add(_pMsm, 1632), IC11_1)
                mstore(add(_pMsm, 1664), IC11_2)
                mstore(add(_pMsm, 1696), IC11_3)
                mstore(add(_pMsm, 1728), calldataload(add(pubSignals, 320)))

                callPrecompile(BLS12_G1MSM, _pMsm, 1760, _pMsm, 128)

                mstore(add(_pMsm, 128), IC0_0)
                mstore(add(_pMsm, 160), IC0_1)
                mstore(add(_pMsm, 192), IC0_2)
                mstore(add(_pMsm, 224), IC0_3)

                callPrecompile(BLS12_G1ADD, _pMsm, 256, _pVk, 128)

                // A
                calldatacopy(_pPairing, pA, 128)

                // B
                calldatacopy(add(_pPairing, 128), pB, 256)

                // alpha1
                mstore(add(_pPairing, 384), alpha_0)
                mstore(add(_pPairing, 416), alpha_1)
                mstore(add(_pPairing, 448), alpha_2)
                mstore(add(_pPairing, 480), alpha_3)

                // -beta2
                mstore(add(_pPairing, 512), negBeta_0)
                mstore(add(_pPairing, 544), negBeta_1)
                mstore(add(_pPairing, 576), negBeta_2)
                mstore(add(_pPairing, 608), negBeta_3)
                mstore(add(_pPairing, 640), negBeta_4)
                mstore(add(_pPairing, 672), negBeta_5)
                mstore(add(_pPairing, 704), negBeta_6)
                mstore(add(_pPairing, 736), negBeta_7)

                // vk_x is already at _pPairing + 768

                // -gamma2
                mstore(add(_pPairing, 896), negGamma_0)
                mstore(add(_pPairing, 928), negGamma_1)
                mstore(add(_pPairing, 960), negGamma_2)
                mstore(add(_pPairing, 992), negGamma_3)
                mstore(add(_pPairing, 1024), negGamma_4)
                mstore(add(_pPairing, 1056), negGamma_5)
                mstore(add(_pPairing, 1088), negGamma_6)
                mstore(add(_pPairing, 1120), negGamma_7)

                // C
                calldatacopy(add(_pPairing, 1152), pC, 128)

                // -delta2
                mstore(add(_pPairing, 1280), negDelta_0)
                mstore(add(_pPairing, 1312), negDelta_1)
                mstore(add(_pPairing, 1344), negDelta_2)
                mstore(add(_pPairing, 1376), negDelta_3)
                mstore(add(_pPairing, 1408), negDelta_4)
                mstore(add(_pPairing, 1440), negDelta_5)
                mstore(add(_pPairing, 1472), negDelta_6)
                mstore(add(_pPairing, 1504), negDelta_7)

                callPrecompile(BLS12_PAIRING_CHECK, _pPairing, 1536, _pPairing, 32)

                isOk := eq(mload(_pPairing), 1)
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all the public signals ∈ F
            checkField(calldataload(add(_pubSignals, 0)))
            checkField(calldataload(add(_pubSignals, 32)))
            checkField(calldataload(add(_pubSignals, 64)))
            checkField(calldataload(add(_pubSignals, 96)))
            checkField(calldataload(add(_pubSignals, 128)))
            checkField(calldataload(add(_pubSignals, 160)))
            checkField(calldataload(add(_pubSignals, 192)))
            checkField(calldataload(add(_pubSignals, 224)))
            checkField(calldataload(add(_pubSignals, 256)))
            checkField(calldataload(add(_pubSignals, 288)))
            checkField(calldataload(add(_pubSignals, 320)))

            // Validate the proof
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
            return(0, 0x20)
        }
    }
}
