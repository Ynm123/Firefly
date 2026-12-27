import { visit } from "unist-util-visit";

/**
 * 表格列宽控制：在 Markdown 表格的「表头单元格」末尾写标记
 *
 *   | 码{8% nowrap} | 名称{20%} | 说明{23%} | 测试关注{49%} |
 *
 * 支持的标记写法（多个参数用空格或逗号分隔）：
 *   {8%}          百分比宽度（也可写 {120px}、{8rem}、{12ch}、{auto}）
 *   {8}           纯数字按百分比处理，等价于 {8%}
 *   {8% nowrap}   该列禁止换行（避免 500 被拆成 50 / 0 这种断行）
 *
 * 插件会：
 *   1. 移除表头里的 {...} 标记，保留原有文字；
 *   2. 给 <table> 插入 <colgroup><col style="width:…"> 并加上 .table-col-widths
 *      （CSS 里对 .table-col-widths 用 table-layout: fixed，宽度才严格生效）；
 *   3. 给 nowrap 列的 th/td 加上 .cell-nowrap。
 *
 * 没有任何合法标记的表格原样输出，行为不变。
 */

// 表头文字末尾的标记：`{...}`
const MARKER_RE = /\{\s*([^{}]*?)\s*\}\s*$/u;

// 宽度取值：auto 或「数字 + 单位」
const WIDTH_RE = /^(?:auto|\d+(?:\.\d+)?(?:%|px|rem|em|ch|vw))$/u;

const CELL_TAGS = new Set(["th", "td"]);

/**
 * 解析标记内容：`8% nowrap` → { width: "8%", nowrap: true }
 * 格式非法时返回 null（保留原文，不破坏表格）
 */
function parseMarker(raw) {
	const parts = raw.split(/[\s,;]+/u).filter(Boolean);
	if (parts.length === 0) return null;

	let width = null;
	let nowrap = false;

	for (const part of parts) {
		const token = part.toLowerCase();
		if (token === "nowrap") {
			nowrap = true;
			continue;
		}
		// 纯数字按百分比处理（{8} → 8%）
		const normalized = /^\d+(?:\.\d+)?$/u.test(token) ? `${token}%` : token;
		if (!WIDTH_RE.test(normalized)) return null;
		if (normalized.endsWith("%")) {
			const percent = Number.parseFloat(normalized);
			if (!(percent > 0 && percent <= 100)) return null;
		}
		width = normalized;
	}

	if (!width && !nowrap) return null;
	return { width, nowrap };
}

/** 取节点下最后一个文本节点（表头文字通常就是一个文本节点） */
function findLastTextNode(node) {
	if (!node || !Array.isArray(node.children)) return null;
	for (let i = node.children.length - 1; i >= 0; i -= 1) {
		const child = node.children[i];
		if (child.type === "text") return child;
		const nested = findLastTextNode(child);
		if (nested) return nested;
	}
	return null;
}

function getClassNameList(node) {
	const existing = node.properties?.className;
	if (Array.isArray(existing)) return existing.slice();
	if (typeof existing === "string" && existing.trim()) {
		return existing.trim().split(/\s+/u);
	}
	return [];
}

function addClass(node, className) {
	const list = getClassNameList(node);
	if (list.includes(className)) return;
	list.push(className);
	node.properties = { ...node.properties, className: list };
}

/**
 * 收集表格内的行。
 * 从根 <table> 进入时向下一层（isRoot = true），遇到内层嵌套表格则直接跳过，
 * 避免把单元格里嵌套表格的行也算进来。
 */
function collectRows(node, rows = [], isRoot = true) {
	if (node?.type !== "element") return rows;
	if (node.tagName === "table") {
		if (!isRoot) return rows;
		for (const child of node.children || []) {
			collectRows(child, rows, false);
		}
		return rows;
	}
	if (node.tagName === "tr") {
		rows.push(node);
		return rows;
	}
	if (Array.isArray(node.children)) {
		for (const child of node.children) collectRows(child, rows, false);
	}
	return rows;
}

function getCells(row) {
	if (!row || !Array.isArray(row.children)) return [];
	return row.children.filter(
		(child) => child.type === "element" && CELL_TAGS.has(child.tagName),
	);
}

/** 表头行：优先 thead > 第一个 tr，其次表格第一行 tr */
function getHeaderCells(table) {
	const thead = table.children.find(
		(child) => child.type === "element" && child.tagName === "thead",
	);
	if (thead) {
		const row = collectRows(thead)[0];
		if (row) return getCells(row);
	}
	const firstRow = collectRows(table)[0];
	return firstRow ? getCells(firstRow) : [];
}

export function rehypeTableColWidths() {
	return (tree) => {
		visit(tree, "element", (table) => {
			if (table.tagName !== "table") return;
			// 幂等：避免插件重复执行时重复插入 colgroup
			if (getClassNameList(table).includes("table-col-widths")) return;

			const headerCells = getHeaderCells(table);
			if (headerCells.length === 0) return;

			const specs = headerCells.map((cell) => {
				const textNode = findLastTextNode(cell);
				if (!textNode) return null;
				const match = textNode.value.match(MARKER_RE);
				if (!match) return null;
				const parsed = parseMarker(match[1]);
				if (!parsed) return null;
				// 移除标记，顺便清掉标记前的空白
				textNode.value = textNode.value
					.slice(0, match.index)
					.replace(/\s+$/u, "");
				return parsed;
			});

			// 整个表格都没有合法标记 → 不改动
			if (!specs.some(Boolean)) return;

			const colgroup = {
				type: "element",
				tagName: "colgroup",
				properties: {},
				children: specs.map((spec) => ({
					type: "element",
					tagName: "col",
					properties: spec?.width ? { style: `width:${spec.width}` } : {},
					children: [],
				})),
			};
			table.children.unshift(colgroup);
			addClass(table, "table-col-widths");

			// nowrap 列：给对应单元格加 .cell-nowrap
			if (specs.some((spec) => spec?.nowrap)) {
				for (const row of collectRows(table)) {
					getCells(row).forEach((cell, index) => {
						if (specs[index]?.nowrap) addClass(cell, "cell-nowrap");
					});
				}
			}
		});
	};
}
