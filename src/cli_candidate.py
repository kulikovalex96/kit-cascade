"""CLI presentation candidate; no network probes on menu open."""
from profile_runtime import OperationStopped
from local_tools import render_qr

def menu(controller, read=input, write=print, qr=lambda link:render_qr('/usr/bin/qrencode',link)):
    while True:
        try:
            current=controller.snapshot()
            write('OUR-CASCADE KIT | EDGE | VLESS + REALITY')
            write('Служба и защита: ACTIVE (локальная проверка)')
            write(f'Активные профили: {len(current.profiles)}')
            from traffic_entry import display
            display(write)
            write('[1] Создать профиль\n[2] Отозвать профиль\n[3] Получить существующий профиль\n[0] Выход')
            choice=read('Выберите действие: ').strip()
            if choice=='0': return
            if choice=='1':
                label=read('Название: ')
                link=controller.change('create',label)
                write('Профиль сохранён; доступ проверяется клиентом.')
                write(link)
                try: write(qr(link))
                except Exception: write('QR недоступен. Используйте ссылку.')
            elif choice in ('2','3'):
                if not current.profiles: write('Нет активных профилей'); continue
                for i,p in enumerate(current.profiles,1): write(f'[{i}] {p.name}')
                v=read('Номер (0 — назад): ').strip()
                if not v.isascii() or not v.isdecimal() or len(v)>9: write('Неверный номер'); continue
                n=int(v)
                if n==0: continue
                if not 1<=n<=len(current.profiles): write('Неверный номер'); continue
                if choice=='3':
                    link=controller.export(current.profiles[n-1])
                    write(link)
                    try: write(qr(link))
                    except Exception: write('QR недоступен. Используйте ссылку.')
                    continue
                if read('Подтвердите отзыв (YES): ')=='YES':
                    controller.change('revoke',current.profiles[n-1]); write('Профиль исключён из активной конфигурации.')
            else: write('Неизвестный пункт')
        except ValueError: write('Некорректное название или параметр.'); continue
        except (EOFError,KeyboardInterrupt): return
        except Exception: write('STOP: состояние требует проверки. Не повторяйте операцию вслепую.'); return
