package ru.morhollow.auth;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import net.kyori.adventure.text.Component;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import io.papermc.paper.event.player.AsyncChatEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.plugin.java.JavaPlugin;

public final class MorHollowAuth extends JavaPlugin implements Listener {
    private static final int ITERATIONS = 210000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Set<UUID> authenticated = ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<UUID, Long> deadlines = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, Integer> failures = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, Long> lockedUntil = new ConcurrentHashMap<>();
    private final Map<UUID, String> pending = new ConcurrentHashMap<>();
    private final Map<UUID, String> registrationPassword = new ConcurrentHashMap<>();
    private YamlConfiguration accounts;
    private Path accountsFile;
    private AuthAccountStore accountStore;
    public boolean isAuthenticated(UUID id) { return authenticated.contains(id); }

    private static Component branded(String message) {
        return Component.text("MORHOLLOW", net.kyori.adventure.text.format.TextColor.fromHexString("#B49AFF"))
            .append(Component.text(" / ", net.kyori.adventure.text.format.TextColor.fromHexString("#858591")))
            .append(Component.text("AUTH", net.kyori.adventure.text.format.TextColor.fromHexString("#F1F1F5")))
            .append(Component.text(" » ", net.kyori.adventure.text.format.TextColor.fromHexString("#858591")))
            .append(Component.text(message, net.kyori.adventure.text.format.TextColor.fromHexString("#F1F1F5")));
    }

    private static void send(Player player, String message) {
        player.sendMessage(branded(message));
    }

    @Override public void onEnable() {
        saveDefaultConfig(); accountsFile=getDataFolder().toPath().resolve("accounts.yml");
        accounts=YamlConfiguration.loadConfiguration(accountsFile.toFile());accountStore=new AuthAccountStore(accounts);
        Bukkit.getPluginManager().registerEvents(this,this);
        Bukkit.getScheduler().runTaskTimer(this,this::checkTimeouts,20L,20L);
        getLogger().info("MorHollowAuth enabled with PBKDF2-HMAC-SHA256 password hashes.");
    }
    @Override public void onDisable() { authenticated.clear(); deadlines.clear(); pending.clear(); registrationPassword.clear(); failures.clear(); lockedUntil.clear(); }
    public boolean onCommand(CommandSender sender,Command command,String label,String[] args) {
        if (!(sender instanceof Player p)) { sender.sendMessage("Команда доступна игроку в игре."); return true; }
        String name=command.getName().toLowerCase(Locale.ROOT), key="accounts."+p.getName().toLowerCase(Locale.ROOT);
        try {
            if (name.equals("cancel")) { pending.remove(p.getUniqueId()); registrationPassword.remove(p.getUniqueId()); send(p, "[MorHollow] Текущий ввод отменён."); return true; }
            if (name.equals("register")) {
                if(args.length!=0){send(p, "[MorHollow] Не указывай пароль в команде. Введи /register без аргументов.");return true;}
                if(pending.containsKey(p.getUniqueId())){send(p, "[MorHollow] Сначала заверши текущий шаг или введи /cancel.");return true;}
                if(accounts.contains(key+".hash")){send(p, "Аккаунт уже создан. Используй /login.");return true;}
                pending.put(p.getUniqueId(),"register-first");send(p, "Введи новый пароль в чат. Сообщение не будет опубликовано.");return true;
            }
            if (name.equals("login")) {
                if(args.length!=0){send(p, "[MorHollow] Не указывай пароль в команде. Введи /login без аргументов.");return true;}
                if(pending.containsKey(p.getUniqueId())){send(p, "[MorHollow] Сначала заверши текущий шаг или введи /cancel.");return true;}
                if(!accounts.contains(key+".hash")){send(p, "Сначала создай аккаунт командой /register.");return true;}
                UUID id=p.getUniqueId();if(lockedUntil.getOrDefault(id,0L)>System.currentTimeMillis()){p.kick(branded("Слишком много попыток входа."));return true;}
                pending.put(id,"login");send(p, "Введи пароль в чат. Сообщение не будет опубликовано.");
                return true;
            }
            if(name.equals("changepassword")){
                if(!isAuthenticated(p.getUniqueId())){send(p, "Сначала войди в аккаунт.");return true;}
                if(args.length!=0){send(p, "[MorHollow] Не указывай пароль в команде. Введи /changepassword без аргументов.");return true;}
                if(pending.containsKey(p.getUniqueId())){send(p, "[MorHollow] Сначала заверши текущий шаг или введи /cancel.");return true;}
                pending.put(p.getUniqueId(),"change-current");send(p, "Введи текущий пароль в чат. Сообщение не будет опубликовано.");return true;
            }
        } catch(Exception e){getLogger().severe("Account operation failed: "+e.getClass().getSimpleName());send(p, "Не удалось выполнить операцию. Обратись к администрации.");return true;}
        return false;
    }
    @EventHandler public void join(PlayerJoinEvent e){UUID id=e.getPlayer().getUniqueId();authenticated.remove(id);deadlines.put(id,System.currentTimeMillis()+getConfig().getInt("login-timeout-seconds",45)*1000L);String key="accounts."+e.getPlayer().getName().toLowerCase(Locale.ROOT);send(e.getPlayer(), "--------------------------------");send(e.getPlayer(), "MORHOLLOW / АВТОРИЗАЦИЯ");send(e.getPlayer(), accounts.contains(key+".hash")?"Аккаунт найден. Для входа введи /login.":"Добро пожаловать! Для регистрации введи /register.");send(e.getPlayer(), "Пароль вводится следующим сообщением и не публикуется.");send(e.getPlayer(), "Для отмены ввода: /cancel");send(e.getPlayer(), "--------------------------------");}
    @EventHandler public void quit(PlayerQuitEvent e){UUID id=e.getPlayer().getUniqueId();authenticated.remove(id);deadlines.remove(id);failures.remove(id);pending.remove(id);registrationPassword.remove(id);}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void move(PlayerMoveEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId())&&e.getTo()!=null&&(e.getFrom().getX()!=e.getTo().getX()||e.getFrom().getZ()!=e.getTo().getZ()))e.setTo(e.getFrom());}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void chat(AsyncChatEvent e){
        UUID id=e.getPlayer().getUniqueId();String step=pending.get(id);
        if(step==null){if(!isAuthenticated(id))e.setCancelled(true);return;}
        e.setCancelled(true);String secret=net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer.plainText().serialize(e.message());
        Player player=e.getPlayer();Bukkit.getScheduler().runTask(this,()->handleSecret(player,step,secret));
    }
    private void handleSecret(Player p,String step,String secret){
        UUID id=p.getUniqueId();String key="accounts."+p.getName().toLowerCase(Locale.ROOT);
        try{
            if(step.equals("register-first")){
                int min=getConfig().getInt("minimum-password-length",10);if(secret.length()<min||secret.length()>128){pending.put(id,"register-first");send(p, "Пароль должен содержать от "+min+" до 128 символов. Введи пароль ещё раз. Для отмены — /cancel.");return;}
                registrationPassword.put(id,secret);pending.put(id,"register-repeat");send(p, "Повтори пароль в чате.");return;
            }
            if(step.equals("register-repeat")){
                String first=registrationPassword.remove(id);if(first==null||!first.equals(secret)){pending.put(id,"register-first");send(p, "Пароли не совпали. Начни ввод заново — отправь новый пароль. Для отмены — /cancel.");return;}pending.remove(id);
                accountStore.register(id,p.getName(),secret);saveAccounts();authenticated.add(id);deadlines.remove(id);send(p, "Аккаунт создан, вход выполнен.");return;
            }
            if(step.equals("login")){
                AuthAccountStore.Account account=accountStore.authenticate(p.getName(),secret);saveAccounts();
                boolean valid=account!=null&&account.id().equals(id);
                if(valid){pending.remove(id);authenticated.add(id);deadlines.remove(id);failures.remove(id);send(p, "Готово! Ты успешно вошёл в аккаунт.");}else{int max=getConfig().getInt("maximum-failed-attempts",5);int n=failures.merge(id,1,Integer::sum);if(n>=max){pending.remove(id);long lockSeconds=getConfig().getLong("lockout-seconds",300);lockedUntil.put(id,System.currentTimeMillis()+lockSeconds*1000L);p.kick(branded("Слишком много неверных паролей. Попробуй позже."));}else{pending.put(id,"login");send(p, "Неверный пароль. Осталось попыток: "+(max-n)+". Введи пароль ещё раз или /cancel.");}}return;
            }
            if(step.equals("change-current")){
                byte[] salt=Base64.getDecoder().decode(accounts.getString(key+".salt"));byte[] expected=Base64.getDecoder().decode(accounts.getString(key+".hash"));
                if(!MessageDigest.isEqual(expected,derive(secret.toCharArray(),salt,accounts.getInt(key+".iterations",ITERATIONS)))){pending.put(id,"change-current");send(p, "Текущий пароль неверен. Попробуй ещё раз или введи /cancel.");return;}
                pending.put(id,"change-new");send(p, "Введи новый пароль в чат.");return;
            }
            if(step.equals("change-new")){int min=getConfig().getInt("minimum-password-length",10);if(secret.length()<min||secret.length()>128){pending.put(id,"change-new");send(p, "Новый пароль должен содержать от "+min+" до 128 символов. Попробуй ещё раз или /cancel.");return;}pending.remove(id);byte[] salt=new byte[16];RANDOM.nextBytes(salt);accounts.set(key+".salt",Base64.getEncoder().encodeToString(salt));accounts.set(key+".hash",Base64.getEncoder().encodeToString(derive(secret.toCharArray(),salt,ITERATIONS)));saveAccounts();send(p, "Пароль изменён.");}
        }catch(Exception ex){pending.remove(id);registrationPassword.remove(id);getLogger().severe("Account operation failed: "+ex.getClass().getSimpleName());send(p, "Не удалось выполнить операцию. Обратись к администрации.");}
    }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void command(PlayerCommandPreprocessEvent e){if(isAuthenticated(e.getPlayer().getUniqueId()))return;String c=e.getMessage().split(" ",2)[0].toLowerCase(Locale.ROOT);if(!Set.of("/login","/register","/changepassword","/cancel").contains(c)){e.setCancelled(true);send(e.getPlayer(), "Сначала авторизуйся: /login или /register.");}}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void interact(PlayerInteractEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId()))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void breakBlock(BlockBreakEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId()))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void place(BlockPlaceEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId()))e.setCancelled(true);}
    private void checkTimeouts(){long now=System.currentTimeMillis();for(Player p:Bukkit.getOnlinePlayers()){if(!isAuthenticated(p.getUniqueId())&&now>=deadlines.getOrDefault(p.getUniqueId(),now+1))p.kick(branded("Время авторизации истекло. Зайди и введи /login."));}}
    private byte[] derive(char[] password,byte[] salt,int iterations)throws Exception{PBEKeySpec spec=new PBEKeySpec(password,salt,iterations,256);try{return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();}finally{spec.clearPassword();Arrays.fill(password,'\0');}}
    private void saveAccounts()throws IOException{Files.createDirectories(accountsFile.getParent());Path temp=accountsFile.resolveSibling("accounts.yml.tmp");accounts.save(temp.toFile());try{Files.move(temp,accountsFile,java.nio.file.StandardCopyOption.REPLACE_EXISTING,java.nio.file.StandardCopyOption.ATOMIC_MOVE);}catch(java.nio.file.AtomicMoveNotSupportedException e){Files.move(temp,accountsFile,java.nio.file.StandardCopyOption.REPLACE_EXISTING);}}
}
