import { visit } from "unist-util-visit";
import { extractText } from "./utils/extractText.js";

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
 * 百分比只是「相对比例」：浏览器会把各列的百分比按比例归一化到表宽
 * （20% + 30% 实际是 40% + 60%；60% + 60% 会被等比压成 50% + 50%），
 * 允许写 >100% 的百分比。但「百分比之和 ≥ 100% 且还有没写宽度的列」时，
 * 没写宽度的列会被压成 0 宽（看不见），构建期会打印警告提醒。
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
			// 允许 >100%：浏览器会按比例归一化，这里只挡 0 和负数
			if (!(percent > 0)) return null;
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

/** 该列写死的宽度（`auto` 与未写标记都按「自适应」处理） */
function fixedWidth(spec) {
	if (!spec?.width || spec.width === "auto") return null;
	return spec.width;
}

/**
 * 校验并在构建期提示：
 * 「写了宽度的列（按百分比计）合计 ≥ 100%」且「还有未写宽度的列」时，
 * 未写宽度的列会被浏览器压成 0 宽（看不见），这里打印警告提醒作者修正。
 */
function warnAutoColumnCollapse(specs, headerCells, file) {
	const percentSum = specs.reduce((sum, spec) => {
		const width = fixedWidth(spec);
		if (!width?.endsWith("%")) return sum;
		return sum + Number.parseFloat(width);
	}, 0);

	const autoColumns = specs
		.map((spec, index) => (fixedWidth(spec) ? 0 : index + 1))
		.filter((column) => column > 0);

	if (percentSum < 100 || autoColumns.length === 0) return;

	const headers = headerCells
		.map((cell) => extractText(cell).trim())
		.join(" | ");
	const where = file?.path ?? file?.history?.[0] ?? "";
	console.warn(
		`[rehype-table-col-widths] ${where ? `${where}: ` : ""}表格「${headers}」的百分比列宽合计为 ${percentSum}%（≥100%），但第 ${autoColumns.join("、")} 列没写宽度，这些列会被压成 0 宽看不见。请把百分比之和降到 100% 以下，或给所有列都写宽度。`,
	);
}

export function rehypeTableColWidths() {
	return (tree, file) => {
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
				children: specs.map((spec) => {
					const width = fixedWidth(spec);
					return {
						type: "element",
						tagName: "col",
						properties: width ? { style: `width:${width}` } : {},
						children: [],
					};
				}),
			};
			table.children.unshift(colgroup);
			addClass(table, "table-col-widths");

			warnAutoColumnCollapse(specs, headerCells, file);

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
