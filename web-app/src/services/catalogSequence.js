const messages = {
  same_keyword: 'Cùng một từ khóa được tìm ít nhất 3 lần liên tiếp trước khi mở sản phẩm.',
  alternating_keywords: 'Hai từ khóa luân phiên ít nhất 4 lượt liên tiếp trước khi mở sản phẩm.',
  rapid_same_keyword: 'Cùng một từ khóa lặp nhanh và đều trước khi mở sản phẩm.',
  rapid_keyword_with_gap: 'Cùng một từ khóa lặp nhanh và đều, với một thao tác xen giữa trước khi mở sản phẩm.',
  repeated_search_view: 'Cùng một từ khóa xuất hiện trong 3 chu kỳ tìm kiếm rồi mở sản phẩm liên tiếp.'
};

function evaluateCatalogSequence(history) {
  // The current confirmed product view closes the sequence under evaluation.
  const lastView = history.findLastIndex(step => step.operation_type === 'product_view');
  const searchRun = history.slice(lastView + 1);
  const [a, b, c, d] = searchRun.slice(-4).map(step => step.keyword).reverse();
  const cycle = history.slice(-5);
  const repeatedCycle = cycle.length === 5 && cycle[0].keyword && cycle.every((step, index) =>
    index % 2 === 0
      ? step.operation_type === 'search' && step.keyword === cycle[0].keyword
      : step.operation_type === 'product_view');

  let pattern = null;
  if (a && a === b && a === c) pattern = 'same_keyword';
  else if (a && b && a !== b && a === c && b === d) pattern = 'alternating_keywords';
  else if (repeatedCycle) pattern = 'repeated_search_view';

  return { pattern, reason: pattern
    ? messages[pattern] + ' Cửa sổ quan sát 45 giây.'
    : 'Chuỗi tìm kiếm và xem sản phẩm chưa khớp mẫu lặp trong 45 giây.' };
}

function evaluateTimedCatalogSequence(history, viewedAt) {
  const previous = evaluateCatalogSequence(history);
  if (previous.pattern && previous.pattern !== 'same_keyword') return previous;

  const minRepeats = 3;
  const maxStepMs = 1450;
  const maxSpreadMs = 650;
  const maxToProductMs = 2400;
  const lastSearch = history.at(-1);
  const endGapMs = viewedAt - lastSearch?.timestamp;
  if (!lastSearch?.keyword || !(endGapMs >= 0 && endGapMs <= maxToProductMs)) return evaluateNoTimedMatch();

  // Try contiguous suffixes consisting of repeated searches and at most one other catalog action.
  for (let size = minRepeats; size <= minRepeats + 1; size++) {
    if (size > history.length) break;
    const suffix = history.slice(-size);
    if (suffix[0].keyword !== lastSearch.keyword) continue;
    const repeats = suffix.filter(step => step.keyword === lastSearch.keyword).length;
    if (repeats < minRepeats || suffix.some(step => !step.keyword && step.operation_type !== "product_view")) continue;
    const gaps = suffix.slice(1).map((step, index) => step.timestamp - suffix[index].timestamp);
    const minGap = Math.min(...gaps);
    const maxGap = Math.max(...gaps);
    if (!(minGap >= 0 && maxGap <= maxStepMs && maxGap - minGap <= maxSpreadMs)) continue;
    const pattern = repeats === suffix.length ? 'rapid_same_keyword' : 'rapid_keyword_with_gap';
    return {
      pattern, reason: messages[pattern] + ' Khoảng cách lớn nhất giữa hai bước là ' + maxGap + ' ms trong cửa sổ 45 giây.',
      repeats, interposedActions: suffix.length - repeats, maxGapMs: maxGap, gapSpreadMs: maxGap - minGap
    };
  }
  return evaluateNoTimedMatch();
}

function evaluateNoTimedMatch() {
  return { pattern: null, reason: "Chuỗi chưa khớp mẫu lặp có nhịp đều, luân phiên từ khóa hoặc lặp tìm kiếm rồi xem sản phẩm trong 45 giây." };
}

function summarizeProductVisit(keywords, product) {
  if (keywords.some(keyword => !keyword)) return { product, keyword: null, repeats: 0 };
  const frequencies = new Map();
  for (const keyword of keywords) frequencies.set(keyword, (frequencies.get(keyword) || 0) + 1);
  const [keyword, repeats] = [...frequencies].find(([, count]) =>
    count > keywords.length / 2 && keywords.length - count <= 1) || [null, 0];
  return { product, keyword, repeats };
}

function evaluateCatalogProgress(history, product) {
  const visits = [];
  let searches = [];
  for (const step of history) {
    if (step.operation_type === 'search') searches.push(step.keyword);
    else {
      visits.push(summarizeProductVisit(searches, step.product));
      searches = [];
    }
  }
  const current = summarizeProductVisit(searches, product);
  let sameProductVisits = 1;
  let repeatSearches = current.repeats;
  if (product && current.keyword) {
    for (let index = visits.length - 1; index >= 0; index--) {
      const visit = visits[index];
      if (visit.product !== product || visit.keyword !== current.keyword) break;
      sameProductVisits++;
      repeatSearches += visit.repeats;
    }
  }
  if (sameProductVisits >= 3 || (sameProductVisits >= 2 && repeatSearches >= 4)) {
    return {
      pattern: 'repeated_product_returns', sameProductVisits, repeatSearches,
      reason: 'Lặp tìm cùng từ khóa và quay lại cùng sản phẩm qua nhiều lượt xem liên tiếp trong 45 giây.'
    };
  }
  if (current.repeats >= 5 && current.repeats === searches.length) {
    return {
      pattern: 'sustained_search_repeats', repeatSearches,
      reason: 'Một từ khóa được tìm ít nhất năm lần trong cùng đợt trước khi xem sản phẩm.'
    };
  }
  const sequence = evaluateCatalogSequence(history);
  if (sequence.pattern === 'alternating_keywords') return sequence;
  return {
    pattern: null,
    reason: 'Chưa đủ bằng chứng lặp từ khóa kéo dài hoặc quay lại cùng sản phẩm trong 45 giây.'
  };
}

module.exports = { evaluateCatalogSequence, evaluateTimedCatalogSequence, evaluateCatalogProgress };

