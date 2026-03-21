#include <signal.h>
#include <string.h>

#include "libcrashdiag/libcrashdiag.h"

const char* libcrashdiag_signal_name(int signal_number) {
  switch (signal_number) {
    case SIGSEGV:
      return "SIGSEGV";
    case SIGABRT:
      return "SIGABRT";
    case SIGBUS:
      return "SIGBUS";
    case SIGILL:
      return "SIGILL";
    case SIGFPE:
      return "SIGFPE";
    case SIGTRAP:
      return "SIGTRAP";
    case SIGUSR1:
      return "SIGUSR1";
    case SIGUSR2:
      return "SIGUSR2";
    default:
      return "UNKNOWN";
  }
}

const char* libcrashdiag_signal_code_name(int signal_number, int signal_code) {
  if (signal_number == SIGSEGV) {
    switch (signal_code) {
      case SEGV_MAPERR:
        return "SEGV_MAPERR";
      case SEGV_ACCERR:
        return "SEGV_ACCERR";
#ifdef SEGV_BNDERR
      case SEGV_BNDERR:
        return "SEGV_BNDERR";
#endif
#ifdef SEGV_PKUERR
      case SEGV_PKUERR:
        return "SEGV_PKUERR";
#endif
      default:
        return "SEGV_UNKNOWN";
    }
  }
  if (signal_number == SIGBUS) {
    switch (signal_code) {
      case BUS_ADRALN:
        return "BUS_ADRALN";
      case BUS_ADRERR:
        return "BUS_ADRERR";
      case BUS_OBJERR:
        return "BUS_OBJERR";
      default:
        return "BUS_UNKNOWN";
    }
  }
  if (signal_number == SIGILL) {
    switch (signal_code) {
      case ILL_ILLOPC:
        return "ILL_ILLOPC";
      case ILL_ILLOPN:
        return "ILL_ILLOPN";
      case ILL_ILLADR:
        return "ILL_ILLADR";
      case ILL_ILLTRP:
        return "ILL_ILLTRP";
      case ILL_PRVOPC:
        return "ILL_PRVOPC";
      case ILL_PRVREG:
        return "ILL_PRVREG";
      case ILL_COPROC:
        return "ILL_COPROC";
      case ILL_BADSTK:
        return "ILL_BADSTK";
      default:
        return "ILL_UNKNOWN";
    }
  }
  if (signal_number == SIGFPE) {
    switch (signal_code) {
      case FPE_INTDIV:
        return "FPE_INTDIV";
      case FPE_INTOVF:
        return "FPE_INTOVF";
      case FPE_FLTDIV:
        return "FPE_FLTDIV";
      case FPE_FLTOVF:
        return "FPE_FLTOVF";
      case FPE_FLTUND:
        return "FPE_FLTUND";
      case FPE_FLTRES:
        return "FPE_FLTRES";
      case FPE_FLTINV:
        return "FPE_FLTINV";
      case FPE_FLTSUB:
        return "FPE_FLTSUB";
      default:
        return "FPE_UNKNOWN";
    }
  }
  if (signal_number == SIGTRAP) {
    switch (signal_code) {
#ifdef TRAP_BRKPT
      case TRAP_BRKPT:
        return "TRAP_BRKPT";
#endif
#ifdef TRAP_TRACE
      case TRAP_TRACE:
        return "TRAP_TRACE";
#endif
#ifdef TRAP_BRANCH
      case TRAP_BRANCH:
        return "TRAP_BRANCH";
#endif
#ifdef TRAP_HWBKPT
      case TRAP_HWBKPT:
        return "TRAP_HWBKPT";
#endif
      default:
        return "TRAP_UNKNOWN";
    }
  }

  return "SI_UNKNOWN";
}

static void libcrashdiag_rollback_installed_signals(
    libcrashdiag_signal_handler_state* state) {
  size_t i;

  if (!state) {
    return;
  }

  if (state->have_on_demand && state->on_demand_signal > 0) {
    sigaction(state->on_demand_signal, &state->previous_on_demand, NULL);
    state->have_on_demand = false;
    state->on_demand_signal = 0;
  }

  for (i = state->fatal_signal_count; i > 0; --i) {
    size_t index = i - 1U;
    sigaction(state->fatal_signals[index], &state->previous_fatal[index], NULL);
  }
  state->fatal_signal_count = 0U;

  if (state->alt_stack_installed) {
    sigaltstack(&state->previous_alt_stack, NULL);
    state->alt_stack_installed = false;
  }
}

bool libcrashdiag_install_signal_handlers(
    const libcrashdiag_signal_handler_config* config,
    libcrashdiag_signal_handler_state* state) {
  struct sigaction action;
  bool use_onstack = false;
  bool have_fatal = false;
  bool have_on_demand = false;
  size_t index;

  if (!config || !state) {
    return false;
  }
  have_fatal = config->fatal_signal_count > 0U;
  have_on_demand = config->on_demand_signal > 0;

  if (!have_fatal && !have_on_demand) {
    return false;
  }

  if (have_fatal &&
      (!config->fatal_handler || !config->fatal_signals ||
       config->fatal_signal_count > LIBCRASHDIAG_MAX_TRACKED_SIGNALS)) {
    return false;
  }

  if (have_on_demand && !config->on_demand_handler) {
    return false;
  }

  memset(state, 0, sizeof(*state));

  if (config->use_alt_stack) {
    stack_t alt_stack;

    if (!config->alt_stack_memory || config->alt_stack_size < MINSIGSTKSZ) {
      return false;
    }

    memset(&alt_stack, 0, sizeof(alt_stack));
    alt_stack.ss_sp = config->alt_stack_memory;
    alt_stack.ss_size = config->alt_stack_size;
    alt_stack.ss_flags = 0;
    if (sigaltstack(&alt_stack, &state->previous_alt_stack) != 0) {
      return false;
    }
    state->alt_stack_installed = true;
    use_onstack = true;
  }

  if (have_fatal) {
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = config->fatal_handler;
    sigfillset(&action.sa_mask);
    action.sa_flags = SA_SIGINFO | (use_onstack ? SA_ONSTACK : 0);

    for (index = 0; index < config->fatal_signal_count; ++index) {
      const int signal_number = config->fatal_signals[index];

      if (signal_number <= 0) {
        libcrashdiag_rollback_installed_signals(state);
        return false;
      }
      if (sigaction(signal_number, &action, &state->previous_fatal[index]) !=
          0) {
        libcrashdiag_rollback_installed_signals(state);
        return false;
      }
      state->fatal_signals[index] = signal_number;
      state->fatal_signal_count = index + 1U;
    }
  }

  if (have_on_demand) {
    if (config->on_demand_signal <= 0) {
      libcrashdiag_rollback_installed_signals(state);
      return false;
    }

    memset(&action, 0, sizeof(action));
    action.sa_sigaction = config->on_demand_handler;
    sigfillset(&action.sa_mask);
    action.sa_flags = SA_SIGINFO | (use_onstack ? SA_ONSTACK : 0);
    if (sigaction(config->on_demand_signal, &action,
                  &state->previous_on_demand) != 0) {
      libcrashdiag_rollback_installed_signals(state);
      return false;
    }
    state->on_demand_signal = config->on_demand_signal;
    state->have_on_demand = true;
  }

  return true;
}

bool libcrashdiag_restore_signal_handlers(
    const libcrashdiag_signal_handler_state* state) {
  size_t index;
  bool ok = true;

  if (!state) {
    return false;
  }

  for (index = 0; index < state->fatal_signal_count; ++index) {
    if (sigaction(state->fatal_signals[index], &state->previous_fatal[index],
                  NULL) != 0) {
      ok = false;
    }
  }

  if (state->have_on_demand && state->on_demand_signal > 0) {
    if (sigaction(state->on_demand_signal, &state->previous_on_demand, NULL) !=
        0) {
      ok = false;
    }
  }

  if (state->alt_stack_installed) {
    if (sigaltstack(&state->previous_alt_stack, NULL) != 0) {
      ok = false;
    }
  }

  return ok;
}
