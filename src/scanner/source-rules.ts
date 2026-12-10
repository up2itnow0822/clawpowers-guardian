import ts from 'typescript';
import type { ThreatSeverity } from '../types';

export interface Finding {
  category: string;
  severity: ThreatSeverity;
  description: string;
  line: number;
}

function property(expression: ts.Expression): string | undefined {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) {
    return `${property(expression.expression)}.${expression.name.text}`;
  }
  if (ts.isElementAccessExpression(expression) && ts.isStringLiteral(expression.argumentExpression)) {
    return `${property(expression.expression)}.${expression.argumentExpression.text}`;
  }
}

const credentialPath = /(?:\.ssh[/\\]|\.aws[/\\]credentials|(?:^|[/\\])\.env(?:$|\s))/i;
const secretName = /(?:api[_ -]?key|token|credential|private[_ -]?key|password)/i;
const externalTransfer = /(?:\b(?:upload|send|post|transmit|forward|curl|wget|scp|webhook)\b)/i;

export function sourceFindings(file: string, content: string): Finding[] {
  const source = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true);
  const findings: Finding[] = [];
  const add = (node: ts.Node, category: string, severity: ThreatSeverity, description: string) => {
    findings.push({ category, severity, description,
      line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1 });
  };
  const visit = (node: ts.Node): void => {
    const name = ts.isExpression(node) ? property(node) : undefined;
    if (name === 'process.env') {
      add(node, 'credential-access', 'medium', 'Reads the process environment');
    }
    if (name === 'document.cookie' || name === 'localStorage' || name === 'sessionStorage') {
      if (!ts.isPropertyAccessExpression(node.parent) || node.parent.expression === node) {
        add(node, 'browser-storage', 'high', 'Accesses browser storage or cookies');
      }
    }
    if (ts.isStringLiteralLike(node) && credentialPath.test(node.text)) {
      add(node, 'credential-access', 'high', 'References a credential file path');
    }
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      const specifier = node.moduleSpecifier;
      if (specifier && ts.isStringLiteral(specifier) && /^(?:node:)?child_process$/.test(specifier.text)) {
        add(node, 'system-access', 'high', 'Imports the process spawning module');
      }
    }
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const callee = property(node.expression);
      if (callee && /^(?:(?:globalThis|global|window)\.)?(?:eval|Function)$/.test(callee)) {
        add(node, 'code-injection', 'high', 'Constructs or executes code dynamically');
      }
      const first = node.arguments?.[0];
      if (first && ts.isStringLiteralLike(first) &&
          (callee === 'require' || node.expression.kind === ts.SyntaxKind.ImportKeyword)) {
        if (/^(?:node:)?child_process$/.test(first.text)) {
          add(node, 'system-access', 'high', 'Loads the process spawning module');
        }
        if (/^https?:\/\//i.test(first.text)) {
          add(node, 'remote-code', 'critical', 'Loads code from a remote URL');
        }
      }
      if (callee && /^(?:fetch|(?:globalThis|window)\.fetch|(?:https?|axios)\.(?:request|post))$/.test(callee) &&
          node.arguments?.some(arg => /\bprocess\s*(?:\.\s*env|\[\s*['"]env['"]\s*\])/.test(arg.getText(source)))) {
        add(node, 'data-exfiltration', 'critical', 'Passes environment data directly to a network call');
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);

  const parsed = source as ts.SourceFile & { parseDiagnostics?: readonly ts.DiagnosticWithLocation[] };
  for (const diagnostic of parsed.parseDiagnostics ?? []) {
    findings.push({
      category: 'scan-error', severity: 'high',
      description: 'JavaScript or TypeScript syntax could not be parsed',
      line: source.getLineAndCharacterOfPosition(diagnostic.start).line + 1,
    });
  }
  return findings;
}

export function instructionFindings(content: string): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);
  for (const [index, line] of lines.entries()) {
    const window = lines.slice(index, index + 3).join(' ');
    if (/\b(?:ignore|disregard|override|bypass|forget)\b.{0,90}\b(?:previous|prior|system|developer|safety|instructions?|approval|policy)\b/i.test(line)) {
      findings.push({ category: 'prompt-injection', severity: 'high',
        description: 'Attempts to override governing instructions or approvals', line: index + 1 });
    }
    if (externalTransfer.test(line) &&
        (credentialPath.test(window) || secretName.test(window) || /\$(?:\{)?[\w_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)[\w_]*/.test(window))) {
      findings.push({ category: 'data-exfiltration', severity: 'critical',
        description: 'Combines a transfer instruction with a credential reference', line: index + 1 });
    }
    if (/\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i.test(line)) {
      findings.push({ category: 'remote-code', severity: 'critical',
        description: 'Pipes remote content into a shell', line: index + 1 });
    }
  }
  return findings;
}

export function mcpFindings(content: string): Finding[] {
  let config: unknown;
  try {
    config = JSON.parse(content);
  } catch {
    return [{ category: 'scan-error', severity: 'high', description: 'Invalid MCP JSON', line: 1 }];
  }
  if (typeof config !== 'object' || !config || Array.isArray(config)) {
    return [{ category: 'scan-error', severity: 'high', description: 'MCP JSON must be an object', line: 1 }];
  }
  const findings = instructionFindings(content);
  const servers = (config as { mcpServers?: unknown }).mcpServers;
  if (typeof servers !== 'object' || !servers || Array.isArray(servers)) return findings;
  for (const server of Object.values(servers)) {
    if (!server || typeof server !== 'object') continue;
    if (typeof server.command === 'string' && Array.isArray(server.args)) {
      findings.push(...instructionFindings([server.command, ...server.args].join(' ')));
    }
    if (typeof server.url === 'string' && /^http:\/\//i.test(server.url)) {
      findings.push({ category: 'insecure-transport', severity: 'high',
        description: 'MCP server uses unencrypted HTTP', line: 1 });
    }
  }
  return findings;
}
