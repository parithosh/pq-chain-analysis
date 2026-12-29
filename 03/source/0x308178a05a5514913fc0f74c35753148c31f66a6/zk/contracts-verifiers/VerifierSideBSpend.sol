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
contract VerifierSideBSpend {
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
    uint256 constant negDelta_0 = 0x0000000000000000000000000000000011b375e65605133ee601b305f1df2a94;
    uint256 constant negDelta_1 = 0xdaf40ea30946fb2a13ddca63feacd0107a4b39ba78acabfba718b353ce86745e;
    uint256 constant negDelta_2 = 0x0000000000000000000000000000000009c59ae2e91068132f4b9d1835618963;
    uint256 constant negDelta_3 = 0x3d2ee41b58919e557bb14967d60516fbb2dd45977bb8b8bdad53e84d6d73329e;
    uint256 constant negDelta_4 = 0x0000000000000000000000000000000013af8634ae8535b64c3cde761445cc57;
    uint256 constant negDelta_5 = 0x6139f9424ffdfdf48ed081aae98e0956803db369c42d81ea6824d9026120b2ce;
    uint256 constant negDelta_6 = 0x000000000000000000000000000000000873948af6525de4162599b845c27f57;
    uint256 constant negDelta_7 = 0x88927f4ec43387ce5ed7304a835033c1e62f9896793dacb92e12dc88df3b1803;

    uint256 constant IC0_0 = 0x000000000000000000000000000000001114894bc6ebc683d6c0303545d86e67;
    uint256 constant IC0_1 = 0x82d190c234ab635ae8108f8e80b8369fb0a22ff309255746c913e90a01202e95;
    uint256 constant IC0_2 = 0x0000000000000000000000000000000004e4e438ebe7b5d3c6a4483edfc79e35;
    uint256 constant IC0_3 = 0x33927176f39d0370162e42a8b0c8b98e0d8012d9a1efadb9bcf21999d90893d2;
    uint256 constant IC1_0 = 0x0000000000000000000000000000000013c09794621da0af77a339f9d305202d;
    uint256 constant IC1_1 = 0x8ab4780f51185028e1a91902d2ac933328e310a77b8a7120746218c9d5cbdd67;
    uint256 constant IC1_2 = 0x000000000000000000000000000000001115fd2eda7d0056db9b23064cdb1049;
    uint256 constant IC1_3 = 0x3069be622844ed758de8130d938c1b11328f99821039a5d4a5ae303c253688af;
    uint256 constant IC2_0 = 0x00000000000000000000000000000000114e0f1a162049b0bc0925725ac7fe54;
    uint256 constant IC2_1 = 0x0dbad625b2caeb520da98300d08d0fba767147cbf2a5cbd339107c29fc31bb76;
    uint256 constant IC2_2 = 0x00000000000000000000000000000000140bb52159233a0cca1bbe544ff3ae0a;
    uint256 constant IC2_3 = 0x65eb9c31d3cda6e71742a42dc70040ef421a9c6814cf3a032f7cb9ba2507820d;
    uint256 constant IC3_0 = 0x00000000000000000000000000000000151baf465ed0f077a5b2830f12ce7e69;
    uint256 constant IC3_1 = 0x313e247209f44660a424441eef097f08ca7998903792a48141841f748d9fbd3b;
    uint256 constant IC3_2 = 0x000000000000000000000000000000000e4b67794d6f23bf84d2f56944e688c2;
    uint256 constant IC3_3 = 0x072a8233be820978d239dc1859027d3e9711d1ca62892c0ecc08af327a7343fc;
    uint256 constant IC4_0 = 0x000000000000000000000000000000000a79d861ddfb63efad85ecf0c46d9b94;
    uint256 constant IC4_1 = 0x4035fd7a0edc4b3570b78adcd56c9e03786305c6bdff3e5cb380d66e43d4e786;
    uint256 constant IC4_2 = 0x0000000000000000000000000000000008ab6c693528811cf1c88d327e7760b5;
    uint256 constant IC4_3 = 0x741ececb35ac92ffb46217dec1d3cbb10fe821a1bba14123d9efeb737793462b;
    uint256 constant IC5_0 = 0x0000000000000000000000000000000015b3fa8836722157fe5663a53a57ae17;
    uint256 constant IC5_1 = 0x3c157f7b4f57f880e19ee64e9f3c51cefefd9e9a910232e9ee95db9a34093e81;
    uint256 constant IC5_2 = 0x0000000000000000000000000000000011e9aae806741350e7792c8853a57500;
    uint256 constant IC5_3 = 0x74a3fbd7ec5565080eb1f4992aa4cc7e8efbbf4027f1b98c283fe578936c664a;
    uint256 constant IC6_0 = 0x00000000000000000000000000000000049747b840c1c3729f1e5182711561c8;
    uint256 constant IC6_1 = 0x91a14ab287d38b2de72143e36045dd76c032e0d7fb40dc84e2e7f3896f084a14;
    uint256 constant IC6_2 = 0x0000000000000000000000000000000001ab92daebe100d8bb713d3a90bf0f6b;
    uint256 constant IC6_3 = 0xa4f7eee5684a28b992610c5d3ca3a6e9318f4b3087a150214c5c433a2b226768;
    uint256 constant IC7_0 = 0x0000000000000000000000000000000009fb508fbd74de14b03ee3666a8b74e8;
    uint256 constant IC7_1 = 0x4666012bb2570a14af3136960bf19920598fedf1fb924b64f66d509428ab783c;
    uint256 constant IC7_2 = 0x0000000000000000000000000000000003e0ca232f7bbf1a8c16d1576b62fc43;
    uint256 constant IC7_3 = 0xcba39d772bddc0e3c9fc46202bd0bb99003a6ce648f3da3ab514b919bad74634;
    uint256 constant IC8_0 = 0x0000000000000000000000000000000003e8484c78b527975299cc643710b5f0;
    uint256 constant IC8_1 = 0x6a2f1a5925a678e28b10fc39fd80d8f823cd8c3181a93a73dbf17e556422769c;
    uint256 constant IC8_2 = 0x0000000000000000000000000000000004b2f07e0d8a8d6d916706b700ecbbc1;
    uint256 constant IC8_3 = 0x767add91992d8092515db68b5fc6977e5d5b3ce903a8d783ee68eb1c4b1624f3;
    uint256 constant IC9_0 = 0x000000000000000000000000000000000c470b0cf8d160e675734224824b1a2b;
    uint256 constant IC9_1 = 0x4580c3565d4fff644f27d85aa9af90633beaa5e377864f54030a3f3baac71108;
    uint256 constant IC9_2 = 0x000000000000000000000000000000000979deea88f9c4c2a8dadf67f0eebb3d;
    uint256 constant IC9_3 = 0xca7c291b1ff6c111dfaa226cfd7cd2fd4f4dea56389fe529e56aa651a7deb08c;
    uint256 constant IC10_0 = 0x000000000000000000000000000000000c4cd681529ccd1dd4faa8a4cd99f1f7;
    uint256 constant IC10_1 = 0xac2b347374c7cca9a4f510450f3b2e2e3a4144ae531c069da598ae62b25fbbf1;
    uint256 constant IC10_2 = 0x00000000000000000000000000000000036ea98ef603d7503f47ff2c7c83a8f6;
    uint256 constant IC10_3 = 0x250d95e3b705bdd5e7aa010942365c45722b2249a7450d85df90c9709f903f51;
    uint256 constant IC11_0 = 0x00000000000000000000000000000000026e6d3f17c6c3e00ca001ed21327045;
    uint256 constant IC11_1 = 0x391c095d3d26f110abd6dba28b8780f6e756320b6de1fe7f7e782d4f47933af4;
    uint256 constant IC11_2 = 0x000000000000000000000000000000000011e2d759c0a64ff1e6fad838f6519a;
    uint256 constant IC11_3 = 0x7fd8cc921e47d2da009f2c1f823826c2bdfc002bea6b4a736e1ec2226778b11a;
    uint256 constant IC12_0 = 0x0000000000000000000000000000000006ee0e06e2806ad420d56845ad34859d;
    uint256 constant IC12_1 = 0xe05d0cf52f78b7f7c4b2dd70bdcbb0338ed9f2065ba6cbb9f0f7ac614f721e93;
    uint256 constant IC12_2 = 0x0000000000000000000000000000000002416c9f7d8ecc1aaab9ac3b11e3f272;
    uint256 constant IC12_3 = 0x0bd107760aa64fd089e076ac91362b7a063a5878be6637d7360fbfcdd95a1490;
    uint256 constant IC13_0 = 0x000000000000000000000000000000000754047b4f353bee1b4c634d0e9ce3cd;
    uint256 constant IC13_1 = 0xd2f20b5cb051bdd7d6efc5e0a5c552d31c56b58a2cb517527c53f8ba2a9cdb56;
    uint256 constant IC13_2 = 0x0000000000000000000000000000000014e786a06fc4b8dabcf2c9fafb5b7afb;
    uint256 constant IC13_3 = 0xcb68d4e1766c13c0c51cb8f5864990f02ec388c4fc61a16cdc6dfffbc50b8c36;
    uint256 constant IC14_0 = 0x0000000000000000000000000000000019ab79d96686c140edb880d174710115;
    uint256 constant IC14_1 = 0x10e61506cfa468db4ea61a829f4773c2c0e683075e8b507be0adb7f6bea2dc99;
    uint256 constant IC14_2 = 0x0000000000000000000000000000000003e426e30bd5850edae1159c24c3a982;
    uint256 constant IC14_3 = 0x02611e215fb082bb86b9b121d1327a08f2897339d2e2890f19bab3a8ffbe8d6c;

    // Memory data
    uint32 constant pPairing = 0;       // 4 pairs (G1, G2): 4 * 384 bytes
    uint32 constant pMsm = 1536;        // Buffer to compute vk_x: 2240 bytes

    uint32 constant pLastMem = 3776;

    function verifyProof(uint256[4] calldata _pA, uint256[8] calldata _pB, uint256[4] calldata _pC, uint256[14] calldata _pubSignals) external view returns (bool) {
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

                mstore(add(_pMsm, 1760), IC12_0)
                mstore(add(_pMsm, 1792), IC12_1)
                mstore(add(_pMsm, 1824), IC12_2)
                mstore(add(_pMsm, 1856), IC12_3)
                mstore(add(_pMsm, 1888), calldataload(add(pubSignals, 352)))

                mstore(add(_pMsm, 1920), IC13_0)
                mstore(add(_pMsm, 1952), IC13_1)
                mstore(add(_pMsm, 1984), IC13_2)
                mstore(add(_pMsm, 2016), IC13_3)
                mstore(add(_pMsm, 2048), calldataload(add(pubSignals, 384)))

                mstore(add(_pMsm, 2080), IC14_0)
                mstore(add(_pMsm, 2112), IC14_1)
                mstore(add(_pMsm, 2144), IC14_2)
                mstore(add(_pMsm, 2176), IC14_3)
                mstore(add(_pMsm, 2208), calldataload(add(pubSignals, 416)))

                callPrecompile(BLS12_G1MSM, _pMsm, 2240, _pMsm, 128)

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
            checkField(calldataload(add(_pubSignals, 352)))
            checkField(calldataload(add(_pubSignals, 384)))
            checkField(calldataload(add(_pubSignals, 416)))

            // Validate the proof
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
            return(0, 0x20)
        }
    }
}
