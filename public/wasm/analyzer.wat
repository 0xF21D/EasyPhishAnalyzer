(module
 (type $0 (func (param i32 i32) (result i32)))
 (type $1 (func (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i32) (result i32)))
 (type $2 (func (result i32)))
 (global $~lib/memory/__data_end i32 (i32.const 8))
 (global $~lib/memory/__stack_pointer (mut i32) (i32.const 32776))
 (global $~lib/memory/__heap_base i32 (i32.const 32776))
 (memory $0 0)
 (table $0 1 1 funcref)
 (elem $0 (i32.const 1))
 (export "scoreSignals" (func $assembly/index/scoreSignals))
 (export "engineVersion" (func $assembly/index/engineVersion))
 (export "memory" (memory $0))
 (func $assembly/index/limited (param $0 i32) (param $1 i32) (result i32)
  local.get $0
  local.get $1
  i32.lt_s
  if (result i32)
   local.get $0
  else
   local.get $1
  end
  return
 )
 (func $assembly/index/scoreSignals (param $0 i32) (param $1 i32) (param $2 i32) (param $3 i32) (param $4 i32) (param $5 i32) (param $6 i32) (param $7 i32) (param $8 i32) (param $9 i32) (result i32)
  (local $10 i32)
  i32.const 0
  local.set $10
  local.get $10
  local.get $0
  i32.const 2
  call $assembly/index/limited
  i32.const 5
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $1
  i32.const 2
  call $assembly/index/limited
  i32.const 10
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $2
  i32.const 2
  call $assembly/index/limited
  i32.const 7
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $3
  i32.const 2
  call $assembly/index/limited
  i32.const 6
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $4
  i32.const 3
  call $assembly/index/limited
  i32.const 7
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $5
  i32.const 2
  call $assembly/index/limited
  i32.const 12
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $6
  i32.const 2
  call $assembly/index/limited
  i32.const 16
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $7
  i32.const 1
  call $assembly/index/limited
  i32.const 14
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $8
  i32.const 2
  call $assembly/index/limited
  i32.const 15
  i32.mul
  i32.add
  local.set $10
  local.get $10
  local.get $9
  i32.const 2
  call $assembly/index/limited
  i32.const 18
  i32.mul
  i32.add
  local.set $10
  local.get $10
  i32.const 100
  i32.gt_s
  if (result i32)
   i32.const 100
  else
   local.get $10
  end
  return
 )
 (func $assembly/index/engineVersion (result i32)
  i32.const 1
  return
 )
)
