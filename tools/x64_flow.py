"""AMD64 instruction adapter with independent LLVM boundary verification."""
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from llvm_decode import Decoder


class FlowDecoder:
    def __init__(self):
        self.capstone = Cs(CS_ARCH_X86, CS_MODE_64)
        self.capstone.detail = True
        self.llvm = Decoder()

    def decode(self, data, address):
        instruction = next(self.capstone.disasm(data, address, count=1), None)
        if instruction is None:
            raise ValueError('Capstone could not decode instruction')
        other = self.llvm.instruction(data, address)
        if instruction.size != other['size']:
            raise ValueError('independent instruction boundaries disagree')
        result = {'size': instruction.size, 'text': other['text'], 'kind': 'ordinary'}
        if instruction.group(CS_GRP_CALL):
            result['kind'] = 'call'
        elif instruction.group(CS_GRP_JUMP) or instruction.mnemonic.startswith('loop'):
            result['kind'] = 'jump' if instruction.mnemonic == 'jmp' else 'conditional'
        elif instruction.group(CS_GRP_RET):
            result['kind'] = 'return'
        elif instruction.mnemonic in ('int', 'int3', 'iret', 'iretq', 'syscall',
                                       'sysenter', 'hlt', 'ud2', 'xbegin', 'xabort'):
            result['kind'] = 'unsupported_control'
        operands = instruction.operands
        if result['kind'] in ('call', 'jump', 'conditional') and operands:
            operand = operands[0]
            if operand.type == X86_OP_IMM:
                result['target_address'] = operand.imm
            elif operand.type == X86_OP_MEM:
                memory = operand.mem
                if memory.base == X86_REG_RIP and not memory.index:
                    result['slot_address'] = address + instruction.size + memory.disp
        result['data_addresses'] = sorted({address + instruction.size + operand.mem.disp
            for operand in operands if operand.type == X86_OP_MEM
            and operand.mem.base == X86_REG_RIP and not operand.mem.index})
        return result

    def close(self):
        self.llvm.close()
