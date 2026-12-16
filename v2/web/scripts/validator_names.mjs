// Каждое имя валидатора в api.ts (второй аргумент call) должно быть среди сгенерированных валидаторов: иначе ответ
// всегда «неизвестного формата» (ISSUES №179).
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
const wire=createRequire(import.meta.url)('../src/generated/wire.cjs');
const api=readFileSync(new URL('../src/api.ts',import.meta.url),'utf8');
const missing=[...new Set([...api.matchAll(/\bcall<[^>]*>\((?:[^,()]|\([^()]*\))*,'([A-Za-z0-9]+)'/g)].map(m=>m[1]))].filter(n=>!(n in wire));
if(missing.length){console.error('api.ts: нет валидаторов',missing.join(', '));process.exit(1)}
