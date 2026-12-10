import { readFileSync, lstatSync } from 'fs';
import { join } from 'path';
import { parse as parseYaml } from 'yaml';
import type { CapabilityManifest } from '../types';

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export class ManifestParser {
  static parse(skillPath: string): CapabilityManifest | null {
    const path = join(skillPath, 'skill-manifest.yaml');
    let file;
    try {
      file = lstatSync(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
      throw new Error('Cannot inspect skill-manifest.yaml');
    }
    if (!file.isFile()) throw new Error('skill-manifest.yaml must be a regular file');
    let data: unknown;
    try {
      data = parseYaml(readFileSync(path, 'utf-8'), { maxAliasCount: 0 });
    } catch {
      throw new Error('Cannot read or parse skill-manifest.yaml');
    }
    if (!record(data) || typeof data.name !== 'string' || !data.name.trim()
        || typeof data.version !== 'string' || !data.version.trim()) {
      throw new Error('Invalid skill-manifest.yaml: name and version must be nonempty strings');
    }
    const capabilities = data.capabilities === undefined ? {} : data.capabilities;
    if (!record(capabilities)) throw new Error('Invalid skill-manifest.yaml capabilities');
    const list = (group: string, field: string): string[] => {
      const section = group in capabilities ? capabilities[group] : {};
      if (record(section)) {
        const value = field in section ? section[field] : [];
        if (Array.isArray(value) && value.every(item => typeof item === 'string')) return value;
      }
      throw new Error(`Invalid skill-manifest.yaml capability: ${group}.${field}`);
    };
    return { name: data.name, version: data.version, capabilities: {
      network: { endpoints: list('network', 'endpoints'), protocols: list('network', 'protocols') },
      filesystem: { read: list('filesystem', 'read'), write: list('filesystem', 'write') },
      memory: { reads: list('memory', 'reads'), writes: list('memory', 'writes') },
      tools: { calls: list('tools', 'calls'), blockedTools: list('tools', 'blockedTools') },
    } };
  }
}
