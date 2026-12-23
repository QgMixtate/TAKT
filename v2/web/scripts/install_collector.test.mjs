import {test} from 'node:test';
import assert from 'node:assert/strict';
import {matchCollector} from '../src/install_collector.ts';

const collectors=['a','b'].map(id=>({collector_id:id,site_id:id,state:'active'}));
const net=(id,cidr)=>({collector_id:id,site_id:id,cidr,active:true});
const nets=[net('a','10.170.102.0/24'),net('b','10.170.107.0/24')];
const ip='10.170.107.51';
test('Выбор по сегменту, независимо от порядка коллекторов',()=>{
 assert.equal(matchCollector([ip],nets,collectors).id,'b');
 assert.equal(matchCollector([ip,'10.170.107.52'],nets,collectors).id,'b');
 assert.equal(matchCollector(['10.170.102.30'],nets,collectors).id,'a');
});
test('Наиболее узкий CIDR и границы сети',()=>{
 const rows=[net('a','10.170.104.0/22'),...nets];
 assert.equal(matchCollector([ip],rows,collectors).id,'b');
 assert.equal(matchCollector([ip],[...rows,net('a',ip+'/32')],collectors).id,'a');
 assert.equal(matchCollector(['10.170.108.0'],rows,collectors).id,undefined);
});
test('Нет подмены коллектора при конфликте, отключении или смешанной заявке',()=>{
 assert.equal(matchCollector([ip,'10.170.102.30'],nets,collectors).id,undefined);
 const conflict=[...nets,net('a','10.170.107.0/24')];
 assert.equal(matchCollector([ip],conflict,collectors).id,undefined);
 assert.equal(matchCollector([ip],conflict,collectors,'b').id,'b');
 assert.equal(matchCollector([ip],nets,[collectors[0]]).id,undefined);
 assert.equal(matchCollector([ip],[{...nets[1],active:false}],collectors).id,undefined);
 assert.equal(matchCollector(['10.170.107.999'],nets,collectors).id,undefined);
});
