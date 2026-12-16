import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import trafficguard, { TrafficGuard, BotGate } from '../node/dist/index.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const datasetPath = join(__dirname, 'dataset.json');
const dataset = JSON.parse(readFileSync(datasetPath, 'utf8'));

const WARMUP_CALLS = 50;
const TIMING_PASSES = 40;

async function runBenchmark(engineName, gateInstance) {
  let correctCategory = 0;
  let correctAction = 0;
  let attackCount = 0;
  let attackBlocked = 0;
  let humanCount = 0;
  let humanAllowed = 0;
  let goodBotCount = 0;
  let goodBotAllowed = 0;

  // Evaluate accuracy once across the 25 canonical scenarios
  for (const item of dataset) {
    const decision = await gateInstance.inspect(item);
    const expected = item.ground_truth;
    if (decision.category === expected.category) {
      correctCategory++;
    }
    if (decision.action === expected.action || (expected.action === 'block' && decision.shouldBlock)) {
      correctAction++;
    }

    if (expected.category === 'attack') {
      attackCount++;
      if (decision.shouldBlock) attackBlocked++;
    }

    if (expected.category === 'human') {
      humanCount++;
      if (decision.action === 'allow') humanAllowed++;
    }

    if (expected.category === 'good_bot') {
      goodBotCount++;
      if (decision.action === 'allow') goodBotAllowed++;
    }
  }

  // Warmup for steady-state JIT timing
  for (let i = 0; i < WARMUP_CALLS; i++) {
    await gateInstance.inspect(dataset[i % dataset.length]);
  }

  // Timed passes: 40 full passes over 25 scenarios = 1,000 timed evaluations
  const latencies = [];
  for (let pass = 0; pass < TIMING_PASSES; pass++) {
    for (const item of dataset) {
      const t0 = performance.now();
      await gateInstance.inspect(item);
      const t1 = performance.now();
      latencies.push((t1 - t0) * 1000); // in microseconds
    }
  }

  latencies.sort((a, b) => a - b);
  const sum = latencies.reduce((acc, v) => acc + v, 0);
  const mean = sum / latencies.length;
  const p50 = latencies[Math.floor(latencies.length * 0.5)];
  const p95 = latencies[Math.floor(latencies.length * 0.95)];
  const p99 = latencies[Math.floor(latencies.length * 0.99)];

  return {
    engine: engineName,
    samples: dataset.length,
    timedEvaluations: latencies.length,
    categoryAccuracy: (correctCategory / dataset.length) * 100,
    actionAccuracy: (correctAction / dataset.length) * 100,
    attackRecall: (attackBlocked / attackCount) * 100,
    humanFalsePositiveRate: ((humanCount - humanAllowed) / humanCount) * 100,
    goodBotPassRate: (goodBotAllowed / goodBotCount) * 100,
    latencyMeanUs: Number(mean.toFixed(1)),
    latencyP50Us: Number(p50.toFixed(1)),
    latencyP95Us: Number(p95.toFixed(1)),
    latencyP99Us: Number(p99.toFixed(1))
  };
}

async function main() {
  console.log('--- Running Science-Backed Benchmark (Node.js) ---');
  console.log(`Evaluating ${dataset.length} canonical scenarios in bench/dataset.json (${WARMUP_CALLS} warmup calls, ${TIMING_PASSES} passes = ${dataset.length * TIMING_PASSES} timed evaluations)...\n`);

  const localGate = new BotGate({ policy: 'balanced', allowGoodBots: true });
  const localResults = await runBenchmark('In-Tree Zero-Dep Engine (JS)', localGate);

  console.log('| Metric | In-Tree Zero-Dep Engine (JS) |');
  console.log('|---|---|');
  console.log(`| Corpus | ${localResults.samples} canonical scenarios (${localResults.timedEvaluations} timed evals) |`);
  console.log(`| Category Classification | ${localResults.categoryAccuracy.toFixed(1)}% |`);
  console.log(`| Action Accuracy | ${localResults.actionAccuracy.toFixed(1)}% |`);
  console.log(`| Attack Block Rate (Recall) | ${localResults.attackRecall.toFixed(1)}% |`);
  console.log(`| Human False Positive Rate | ${localResults.humanFalsePositiveRate.toFixed(1)}% |`);
  console.log(`| Good Bot Passthrough Rate | ${localResults.goodBotPassRate.toFixed(1)}% |`);
  console.log(`| Mean Latency | ${localResults.latencyMeanUs} µs (${(localResults.latencyMeanUs / 1000).toFixed(3)} ms) |`);
  console.log(`| p95 Latency | ${localResults.latencyP95Us} µs |`);
  console.log(`| Offline / Zero-Dep | Yes (0 required dependencies) |`);
  console.log('\nNote: TypeSafe System One (jev-latest) is an optional cloud escalation tier (`@typesafe-ai/sdk`) and is not measured in this offline local benchmark.');
}

main().catch(console.error);
