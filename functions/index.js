const { onCall, HttpsError } = require("firebase-functions/v2/https");
const { setGlobalOptions } = require("firebase-functions/v2");
const { initializeApp } = require("firebase-admin/app");
const { getAuth } = require("firebase-admin/auth");
const { getFirestore, FieldValue } = require("firebase-admin/firestore");

initializeApp();
const db = getFirestore();
setGlobalOptions({ region: "asia-south1", maxInstances: 10 });

const ROUND_SECONDS = 60;
const WINNER_SECONDS = 10;
const HOUSE_COUNT = 13;
const MIN_BET = 20;
const MAX_BET_PER_HOUSE = 10000;

function requireUser(request) {
  if (!request.auth) throw new HttpsError("unauthenticated", "Login required.");
  return request.auth.uid;
}

function roundCode(number) {
  return "NX-" + String(number).padStart(6, "0");
}

exports.getRoundState = onCall(async (request) => {
  requireUser(request);
  const ref = db.doc("game/current");
  const now = Date.now();
  const result = await db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    if (!snap.exists) {
      const data = {
        roundNumber: 1,
        roundId: roundCode(1),
        phase: "betting",
        startsAt: now,
        endsAt: now + ROUND_SECONDS * 1000,
        selectionStartsAt: null,
        selectionEndsAt: null,
        winnerIndex: null,
        winnerSelectedAt: null,
        winnerAt: null,
        winnerUntil: null,
        updatedAt: FieldValue.serverTimestamp()
      };
      tx.set(ref, data);
      return data;
    }
    let data = snap.data();
    if (data.phase === "betting" && now >= data.endsAt) {
      data = { ...data, phase: "selection", selectionStartsAt: now, selectionEndsAt: now + ROUND_SECONDS * 1000, updatedAt: FieldValue.serverTimestamp() };
      tx.set(ref, data);
    } else if (data.phase === "selection" && data.winnerIndex !== null) {
      data = { ...data, phase: "winner", winnerAt: now, winnerUntil: now + WINNER_SECONDS * 1000, updatedAt: FieldValue.serverTimestamp() };
      tx.set(ref, data);
      tx.set(db.doc("roundResults/" + data.roundId), {
        roundId: data.roundId, roundNumber: data.roundNumber,
        winnerIndex: data.winnerIndex, winnerAt: now,
        winnerSelectedBy: data.winnerSelectedBy || null,
        createdAt: FieldValue.serverTimestamp()
      });
    } else if (data.phase === "selection" && now >= data.selectionEndsAt) {
      data = { ...data, phase: "admin_required", updatedAt: FieldValue.serverTimestamp() };
      tx.set(ref, data);
    } else if (data.phase === "admin_required" && data.winnerIndex !== null) {
      data = { ...data, phase: "winner", winnerAt: now, winnerUntil: now + WINNER_SECONDS * 1000, updatedAt: FieldValue.serverTimestamp() };
      tx.set(ref, data);
      tx.set(db.doc("roundResults/" + data.roundId), {
        roundId: data.roundId, roundNumber: data.roundNumber,
        winnerIndex: data.winnerIndex, winnerAt: now,
        winnerSelectedBy: data.winnerSelectedBy || null,
        createdAt: FieldValue.serverTimestamp()
      });
    } else if (data.phase === "winner" && now >= data.winnerUntil) {
      const nextNumber = Number(data.roundNumber || 1) + 1;
      data = {
        roundNumber: nextNumber, roundId: roundCode(nextNumber), phase: "betting",
        startsAt: now, endsAt: now + ROUND_SECONDS * 1000,
        selectionStartsAt: null, selectionEndsAt: null, winnerIndex: null,
        winnerSelectedAt: null, winnerAt: null, winnerUntil: null,
        updatedAt: FieldValue.serverTimestamp()
      };
      tx.set(ref, data);
    }
    return data;
  });
  return {
    roundNumber: result.roundNumber,
    roundId: result.roundId,
    phase: result.phase,
    startsAt: result.startsAt,
    endsAt: result.endsAt,
    selectionStartsAt: result.selectionStartsAt,
    selectionEndsAt: result.selectionEndsAt,
    winnerIndex: result.winnerIndex,
    winnerSelectedAt: result.winnerSelectedAt,
    winnerAt: result.winnerAt,
    winnerUntil: result.winnerUntil
  };
});

exports.placeBets = onCall(async (request) => {
  const uid = requireUser(request);
  const bets = request.data && request.data.bets;
  const requestId = String((request.data && request.data.requestId) || "");
  if (!Array.isArray(bets) || bets.length < 1 || bets.length > HOUSE_COUNT) {
    throw new HttpsError("invalid-argument", "Select between 1 and 13 houses.");
  }
  if (!/^[A-Za-z0-9_-]{12,80}$/.test(requestId)) {
    throw new HttpsError("invalid-argument", "A valid requestId is required.");
  }
  const normalized = [];
  const seen = new Set();
  for (const item of bets) {
    const houseIndex = Number(item && item.houseIndex);
    const amount = Number(item && item.amount);
    if (!Number.isInteger(houseIndex) || houseIndex < 0 || houseIndex >= HOUSE_COUNT ||
        !Number.isSafeInteger(amount) || amount < MIN_BET || amount > MAX_BET_PER_HOUSE ||
        seen.has(houseIndex)) {
      throw new HttpsError("invalid-argument", "Invalid house or bet amount.");
    }
    seen.add(houseIndex);
    normalized.push({ houseIndex, amount });
  }
  const total = normalized.reduce((sum, item) => sum + item.amount, 0);
  if (!Number.isSafeInteger(total) || total > 130000) {
    throw new HttpsError("invalid-argument", "Total bet is too high.");
  }

  const roundRef = db.doc("game/current");
  const userRef = db.doc("users/" + uid);
  const result = await db.runTransaction(async (tx) => {
    const [roundSnap, userSnap] = await Promise.all([tx.get(roundRef), tx.get(userRef)]);
    if (!roundSnap.exists || roundSnap.data().phase !== "betting" ||
        Date.now() >= roundSnap.data().endsAt) {
      throw new HttpsError("failed-precondition", "Betting is closed for this round.");
    }
    if (!userSnap.exists) throw new HttpsError("failed-precondition", "Player wallet is not ready.");
    const round = roundSnap.data();
    const betRef = db.doc("roundBets/" + round.roundId + "_" + uid);
    const betSnap = await tx.get(betRef);
    if (betSnap.exists) return { alreadyPlaced: true, total: betSnap.data().total };
    const coins = Number(userSnap.data().coins || 0);
    if (!Number.isSafeInteger(coins) || coins < total) {
      throw new HttpsError("failed-precondition", "Not enough Coins.");
    }
    tx.update(userRef, { coins: coins - total, updatedAt: FieldValue.serverTimestamp() });
    tx.create(betRef, {
      uid, roundId: round.roundId, roundNumber: round.roundNumber,
      requestId, bets: normalized, total, createdAt: FieldValue.serverTimestamp()
    });
    tx.create(db.doc("coinTransactions/bet_" + round.roundId + "_" + uid), {
      uid, type: "bet", amount: -total, balanceAfter: coins - total,
      roundId: round.roundId, requestId, createdAt: FieldValue.serverTimestamp()
    });
    return { alreadyPlaced: false, total, balance: coins - total, roundId: round.roundId };
  });
  return result;
});

exports.claimRoundReward = onCall(async (request) => {
  const uid = requireUser(request);
  const roundId = String((request.data && request.data.roundId) || "");
  if (!/^NX-[0-9]{6}$/.test(roundId)) {
    throw new HttpsError("invalid-argument", "Invalid round ID.");
  }
  const resultRef = db.doc("roundResults/" + roundId);
  const betQuery = db.collection("roundBets").where("uid", "==", uid).where("roundId", "==", roundId).limit(1);
  const userRef = db.doc("users/" + uid);
  const claimRef = db.doc("roundClaims/" + roundId + "_" + uid);
  const result = await db.runTransaction(async (tx) => {
    const [resultSnap, betQuerySnap, userSnap, claimSnap] = await Promise.all([
      tx.get(resultRef), tx.get(betQuery), tx.get(userRef), tx.get(claimRef)
    ]);
    if (claimSnap.exists) return { alreadyClaimed: true, reward: claimSnap.data().reward || 0 };
    if (!resultSnap.exists) {
      throw new HttpsError("failed-precondition", "Round result is not available yet.");
    }
    if (!userSnap.exists) throw new HttpsError("failed-precondition", "Player wallet not found.");
    const betSnap = betQuerySnap.docs[0];
    if (!betSnap) {
      tx.create(claimRef, { uid, roundId, reward: 0, createdAt: FieldValue.serverTimestamp() });
      return { alreadyClaimed: false, reward: 0, balance: Number(userSnap.data().coins || 0) };
    }
    const bet = betSnap.data();
    const winningStake = (bet.bets || []).filter(x => x.houseIndex === resultSnap.data().winnerIndex)
      .reduce((sum, x) => sum + x.amount, 0);
    const reward = winningStake * 10;
    const coins = Number(userSnap.data().coins || 0);
    if (!Number.isSafeInteger(reward) || !Number.isSafeInteger(coins + reward)) {
      throw new HttpsError("failed-precondition", "Reward amount is invalid.");
    }
    tx.create(claimRef, {
      uid, roundId, reward, winningStake,
      winnerIndex: resultSnap.data().winnerIndex,
      createdAt: FieldValue.serverTimestamp()
    });
    if (reward > 0) {
      tx.update(userRef, { coins: coins + reward, updatedAt: FieldValue.serverTimestamp() });
      tx.create(db.doc("coinTransactions/win_" + roundId + "_" + uid), {
        uid, type: "win", amount: reward, balanceAfter: coins + reward,
        roundId, winnerIndex: resultSnap.data().winnerIndex,
        createdAt: FieldValue.serverTimestamp()
      });
    }
    return { alreadyClaimed: false, reward, balance: coins + reward, winningStake };
  });
  return result;
});


exports.bootstrapAdmin = onCall(async (request) => {
  const uid = requireUser(request);
  const email = String((request.auth.token && request.auth.token.email) || "").toLowerCase();
  if (email !== "nexzoratecnology@gmail.com" || request.auth.token.email_verified !== true) {
    throw new HttpsError("permission-denied", "Verified business admin email required.");
  }
  await getAuth().setCustomUserClaims(uid, { admin: true });
  return { success: true, message: "Admin access enabled. Sign out and sign in again." };
});

exports.adminSetWinningHouse = onCall(async (request) => {
  requireUser(request);
  if (request.auth.token.admin !== true) throw new HttpsError("permission-denied", "Admin permission required.");
  const houseIndex = Number(request.data && request.data.houseIndex);
  if (!Number.isInteger(houseIndex) || houseIndex < 0 || houseIndex >= HOUSE_COUNT) throw new HttpsError("invalid-argument", "Choose a valid house (0 to 12).");
  const roundRef = db.doc("game/current");
  return db.runTransaction(async (tx) => {
    const roundSnap = await tx.get(roundRef);
    if (!roundSnap.exists || !["selection", "admin_required"].includes(roundSnap.data().phase)) throw new HttpsError("failed-precondition", "Winner can only be selected after betting closes.");
    const round = roundSnap.data();
    if (round.winnerIndex !== null) throw new HttpsError("failed-precondition", "Winning House is already locked for this round.");
    tx.update(roundRef, { winnerIndex: houseIndex, winnerSelectedBy: request.auth.uid, winnerSelectedAt: FieldValue.serverTimestamp(), updatedAt: FieldValue.serverTimestamp() });
    return { success: true, roundId: round.roundId, winnerIndex: houseIndex };
  });
});

exports.adminAdjustCoins = onCall(async (request) => {
  const adminUid = requireUser(request);
  if (request.auth.token.admin !== true) {
    throw new HttpsError("permission-denied", "Admin permission required.");
  }
  const uid = String((request.data && request.data.uid) || "");
  const amount = Number(request.data && request.data.amount);
  const requestId = String((request.data && request.data.requestId) || "");
  if (!uid || !Number.isSafeInteger(amount) || amount <= 0 ||
      amount > 10000 || !/^coinreq_[A-Za-z0-9_-]{12,80}$/.test(requestId)) {
    throw new HttpsError("invalid-argument", "Invalid coin request approval.");
  }
  const coinRequestId = requestId.slice("coinreq_".length);
  const userRef = db.doc("users/" + uid);
  const requestRef = db.doc("coinRequests/" + coinRequestId);
  const ledgerRef = db.doc("coinTransactions/admin_" + requestId);
  const result = await db.runTransaction(async (tx) => {
    const [userSnap, requestSnap, ledgerSnap] = await Promise.all([
      tx.get(userRef), tx.get(requestRef), tx.get(ledgerRef)
    ]);
    if (!requestSnap.exists) {
      throw new HttpsError("not-found", "Coin request not found.");
    }
    const coinRequest = requestSnap.data();
    if (coinRequest.uid !== uid || coinRequest.amount !== amount) {
      throw new HttpsError("failed-precondition", "Coin request details do not match.");
    }
    if (ledgerSnap.exists) {
      if (coinRequest.status === "pending") {
        tx.update(requestRef, {
          status: "approved",
          approvedAt: FieldValue.serverTimestamp(),
          approvedBy: adminUid
        });
      }
      return { alreadyProcessed: true };
    }
    if (coinRequest.status !== "pending") {
      throw new HttpsError("failed-precondition", "Coin request is already processed.");
    }
    if (!userSnap.exists) throw new HttpsError("not-found", "Player not found.");
    const coins = Number(userSnap.data().coins || 0);
    const next = coins + amount;
    if (!Number.isSafeInteger(coins) || coins < 0 || !Number.isSafeInteger(next)) {
      throw new HttpsError("failed-precondition", "Balance is invalid.");
    }
    tx.update(userRef, { coins: next, updatedAt: FieldValue.serverTimestamp() });
    tx.update(requestRef, {
      status: "approved",
      approvedAt: FieldValue.serverTimestamp(),
      approvedBy: adminUid
    });
    tx.create(ledgerRef, {
      uid, adminUid, type: "admin_adjustment", amount,
      balanceAfter: next, requestId, createdAt: FieldValue.serverTimestamp()
    });
    return { alreadyProcessed: false, balance: next };
  });
  return result;
});
