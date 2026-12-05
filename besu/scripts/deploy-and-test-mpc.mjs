import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  Contract,
  ContractFactory,
  JsonRpcProvider,
  Wallet,
  ZeroHash,
  getCreateAddress,
  id,
} from 'ethers';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const besuDir = path.resolve(here, '..');
const repoRoot = path.resolve(besuDir, '..');
const contractsDir = path.join(repoRoot, 'contracts');
const rpcUrl = process.env.BESU_RPC_URL ?? 'http://127.0.0.1:8545';
const expectedChainId = BigInt(process.env.BESU_CHAIN_ID ?? '20261205');

// Publicly documented Anvil development key. Never use on a public or
// production network. The matching address is funded only in qbftConfigFile.
const LOCAL_ONLY_PRIVATE_KEY =
  '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const EXPECTED_LOCAL_ADDRESS = '0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266';
const TX_OVERRIDES = {
  gasLimit: 12_000_000n,
  maxFeePerGas: 3_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
};

function artifact(relativePath) {
  const fullPath = path.join(contractsDir, 'out', relativePath);
  if (!fs.existsSync(fullPath)) {
    throw new Error(`Missing Foundry artifact ${fullPath}; run forge build first.`);
  }
  const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
  const bytecode = parsed.bytecode?.object;
  if (!bytecode || bytecode === '0x') {
    throw new Error(`Artifact ${fullPath} has no deployable bytecode.`);
  }
  return { abi: parsed.abi, bytecode: bytecode.startsWith('0x') ? bytecode : `0x${bytecode}` };
}

async function waitForQbft(provider) {
  const deadline = Date.now() + 120_000;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const validators = await provider.send('qbft_getValidatorsByBlockNumber', ['latest']);
      const peers = BigInt(await provider.send('net_peerCount', []));
      const block = BigInt(await provider.send('eth_blockNumber', []));
      if (Array.isArray(validators) && validators.length === 4 && peers >= 3n && block > 0n) {
        return { validators, peers, block };
      }
      lastError = new Error(`validators=${validators?.length ?? 'unknown'}, peers=${peers}, block=${block}`);
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 2_000));
  }
  throw new Error(`Besu QBFT did not become ready: ${lastError?.message ?? 'timeout'}`);
}

function modexpWord(value) {
  return BigInt(value).toString(16).padStart(64, '0');
}

async function verifyModexpPrecompile(provider) {
  // 2^5 mod 13 = 6. EIP-198/2565 MODEXP precompile is address 0x05.
  const input = `0x${modexpWord(32)}${modexpWord(32)}${modexpWord(32)}${modexpWord(2)}${modexpWord(5)}${modexpWord(13)}`;
  const result = await provider.call({
    to: '0x0000000000000000000000000000000000000005',
    data: input,
  });
  assert.equal(BigInt(result), 6n, 'Besu MODEXP precompile at 0x05 returned the wrong result');
}

async function main() {
  const provider = new JsonRpcProvider(rpcUrl);
  const network = await provider.getNetwork();
  assert.equal(network.chainId, expectedChainId, `wrong Besu chain ID: ${network.chainId}`);

  const clientVersion = await provider.send('web3_clientVersion', []);
  const qbft = await waitForQbft(provider);
  await verifyModexpPrecompile(provider);
  console.log(`Connected to ${clientVersion}`);
  console.log(`QBFT validators: ${qbft.validators.length}; peers: ${qbft.peers}; block: ${qbft.block}`);
  console.log('MODEXP precompile 0x05: passed');

  const wallet = new Wallet(LOCAL_ONLY_PRIVATE_KEY, provider);
  assert.equal(wallet.address.toLowerCase(), EXPECTED_LOCAL_ADDRESS.toLowerCase());

  const targetArtifact = artifact('PBTAAmountTarget.sol/PBTAAmountTarget.json');
  const targetFactory = new ContractFactory(targetArtifact.abi, targetArtifact.bytecode, wallet);
  const target = await targetFactory.deploy(TX_OVERRIDES);
  await target.waitForDeployment();
  const targetAddress = await target.getAddress();
  console.log(`M8 amount-bound action target deployed: ${targetAddress}`);

  // Predict the next CREATE address before asking the Rust DKG/signing fixture
  // generator to bind its group-key ID and authorization to this executor.
  const nextNonce = await provider.getTransactionCount(wallet.address, 'pending');
  const predictedExecutorAddress = getCreateAddress({ from: wallet.address, nonce: nextNonce });

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pbta-mpc-besu-fixture-'));
  const fixturePath = path.join(tempDir, 'fixture.json');
  try {
    const requestedAmount = process.env.PBTA_REQUESTED_AMOUNT ?? '1000000000';
    const maxTotalRisk = process.env.PBTA_MAX_TOTAL_RISK ?? '100';
    const stateDir = process.env.PBTA_MPC_STATE_DIR ??
      path.join(os.homedir(), '.local', 'state', 'pbta', 'mpc-besu', 'state');
    const keyDir = process.env.PBTA_MPC_KEY_DIR ??
      path.join(os.homedir(), '.local', 'state', 'pbta', 'mpc-gate', 'keys');
    const mpSpdzHome = process.env.MP_SPDZ_HOME ?? path.join(repoRoot, 'mpc', 'vendor', 'MP-SPDZ');

    const cargoOutput = execFileSync(
      'cargo',
      [
        'run', '--quiet', '-p', 'pbta-signer', '--example', 'mpc_besu_e2e_fixture', '--',
        requestedAmount, maxTotalRisk, network.chainId.toString(), predictedExecutorAddress,
        targetAddress, fixturePath, stateDir, keyDir, mpSpdzHome,
      ],
      { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    );
    process.stdout.write(cargoOutput);
    if (!fs.existsSync(fixturePath)) {
      throw new Error('MPC policy did not accept the request; no FROST signature fixture was produced.');
    }
    const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
    assert.equal(fixture.mpcAccepted, true, 'fixture was not produced after MPC acceptance');
    assert.equal(fixture.frostSignerCount, 2, 'fixture did not use a 2-of-3 signing quorum');

    assert.equal(fixture.executorAddress.toLowerCase(), predictedExecutorAddress.toLowerCase());
    assert.equal(fixture.targetAddress.toLowerCase(), targetAddress.toLowerCase());

    const executorArtifact = artifact('PBTAExecutor.sol/PBTAExecutor.json');
    const executorFactory = new ContractFactory(executorArtifact.abi, executorArtifact.bytecode, wallet);
    const executor = await executorFactory.deploy(
      fixture.groupKeyId,
      BigInt(fixture.epoch),
      BigInt(fixture.publicKeyX),
      BigInt(fixture.publicKeyY),
      [targetAddress],
      [id('execute(uint64)').slice(0, 10)],
      TX_OVERRIDES,
    );
    await executor.waitForDeployment();
    const executorAddress = await executor.getAddress();
    assert.equal(
      executorAddress.toLowerCase(),
      predictedExecutorAddress.toLowerCase(),
      'executor CREATE address differs from the DKG context address',
    );
    console.log(`PBTAExecutor deployed: ${executorAddress}`);

    // Cross-check the Rust-derived DKG identity with the Solidity implementation.
    const rosterHash = await executor.computeRosterHash(fixture.participantIds);
    assert.equal(rosterHash.toLowerCase(), fixture.rosterHash.toLowerCase());
    const onChainGroupId = await executor.computeGroupKeyId(
      fixture.ceremonyId,
      ZeroHash,
      BigInt(fixture.epoch),
      BigInt(fixture.threshold),
      BigInt(fixture.participantCount),
      fixture.rosterHash,
      fixture.transcriptHash,
      BigInt(fixture.publicKeyX),
      BigInt(fixture.publicKeyY),
    );
    assert.equal(onChainGroupId.toLowerCase(), fixture.groupKeyId.toLowerCase());
    assert.equal((await executor.activeGroupKeyId()).toLowerCase(), fixture.groupKeyId.toLowerCase());

    const auth = fixture.authorization;
    const action = fixture.action;
    const proof = fixture.workflowProof;
    const signature = fixture.signature;

    // This read-only call verifies the actual DKG-generated FROST signature
    // on Besu before we submit a state-changing execution transaction.
    const validatedDigest = await executor.validateAuthorizationWithSignature.staticCall(
      auth,
      action,
      fixture.workflowInstanceId,
      fixture.stepCount,
      proof,
      signature,
      { gasLimit: TX_OVERRIDES.gasLimit },
    );
    assert.equal(validatedDigest.toLowerCase(), fixture.authorizationDigest.toLowerCase());

    const tx = await executor.executeAuthorization(
      auth,
      action,
      fixture.workflowInstanceId,
      fixture.stepCount,
      proof,
      signature,
      TX_OVERRIDES,
    );
    const receipt = await tx.wait();
    assert.ok(receipt && receipt.status === 1, 'execution transaction failed');

    const targetRead = new Contract(targetAddress, targetArtifact.abi, provider);
    assert.equal(await targetRead.totalExecuted(), BigInt(requestedAmount), 'Besu target did not receive the signed amount');
    assert.equal(await targetRead.lastAmount(), BigInt(requestedAmount), 'target lastAmount differs from signed calldata');
    assert.equal(await targetRead.executionCount(), 1n, 'Besu target action was not executed exactly once');
    assert.equal(
      (await targetRead.lastCaller()).toLowerCase(),
      executorAddress.toLowerCase(),
      'target was not called by PBTAExecutor',
    );
    assert.equal(await executor.executedAuthorization(fixture.authorizationDigest), true);
    assert.equal(await executor.executedWorkflowStep(auth.workflowRoot, 0), true);

    const workflowState = await executor.workflowStates(auth.workflowRoot);
    assert.equal(workflowState[1], 1n); // nextStepIndex
    assert.equal(workflowState[2], 1n); // stateVersion
    assert.equal(workflowState[3], true); // initialized

    let replayRejected = false;
    try {
      await executor.executeAuthorization.staticCall(
        auth,
        action,
        fixture.workflowInstanceId,
        fixture.stepCount,
        proof,
        signature,
        { gasLimit: TX_OVERRIDES.gasLimit },
      );
    } catch {
      replayRejected = true;
    }
    assert.equal(replayRejected, true, 'second execution attempt was not rejected');

    console.log('\nBESU PBTA END-TO-END: PASS');
    console.log(`  chainId:       ${network.chainId}`);
    console.log(`  executor:      ${executorAddress}`);
    console.log(`  action target: ${targetAddress}`);
    console.log(`  groupKeyId:    ${fixture.groupKeyId}`);
    console.log(`  group epoch:   ${fixture.epoch}`);
    console.log(`  auth digest:   ${fixture.authorizationDigest}`);
    console.log(`  tx hash:       ${receipt.hash}`);
    console.log(`  block:         ${receipt.blockNumber}`);
    console.log(`  target.totalExecuted: ${requestedAmount}`);
    console.log('  target.executionCount: 1');
    console.log('  workflow state: nextStepIndex=1, stateVersion=1');
    console.log('  FROST quorum: 2-of-3; two persistent signature shares');
    console.log('  MPC preflight: all three parties accepted');
    console.log('  replay attempt: rejected');
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
    await provider.destroy();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
