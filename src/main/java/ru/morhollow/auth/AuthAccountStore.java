package ru.morhollow.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import org.bukkit.configuration.file.YamlConfiguration;

/** Shared password verification for the Minecraft login and HTTPS website endpoint. */
public final class AuthAccountStore {
    private static final int ITERATIONS=210000;
    private static final SecureRandom RANDOM=new SecureRandom();
    private final YamlConfiguration data;
    private final ConcurrentHashMap<String,AttemptState> attempts=new ConcurrentHashMap<>();
    public AuthAccountStore(YamlConfiguration data){this.data=data;}
    public synchronized Account register(String name,String password)throws Exception{return register(name,UUID.randomUUID(),password);}
    public synchronized Account register(String name,UUID playerId,String password)throws Exception{
        if(password.length()<10||password.length()>128)throw new IllegalArgumentException("password length");
        String key=key(name);if(data.contains(key+".hash"))throw new IllegalStateException("exists");
        byte[] salt=new byte[16];RANDOM.nextBytes(salt);byte[] hash=derive(password.toCharArray(),salt,ITERATIONS);UUID id=playerId;long now=System.currentTimeMillis()/1000L;
        data.set(key+".uuid",id.toString());data.set(key+".name",name);data.set(key+".salt",Base64.getEncoder().encodeToString(salt));data.set(key+".hash",Base64.getEncoder().encodeToString(hash));data.set(key+".iterations",ITERATIONS);data.set(key+".created_at",now);data.set(key+".last_login",now);
        return new Account(id,name,now,now);
    }
    public synchronized Account authenticate(String name,String password){
        String canonical=key(name);long now=System.currentTimeMillis()/1000L;AttemptState state=attempts.computeIfAbsent(canonical,k->new AttemptState());
        synchronized(state){if(state.lockedUntil>now)return null;}
        if(!data.contains(canonical+".hash"))return failed(canonical,state,now);
        try{byte[] salt=Base64.getDecoder().decode(data.getString(canonical+".salt"));byte[] expected=Base64.getDecoder().decode(data.getString(canonical+".hash"));byte[] actual=derive(password.toCharArray(),salt,data.getInt(canonical+".iterations",ITERATIONS));
            if(!MessageDigest.isEqual(expected,actual))return failed(canonical,state,now);
            UUID id=UUID.fromString(data.getString(canonical+".uuid"));String storedName=data.getString(canonical+".name",name);long created=data.getLong(canonical+".created_at",now);data.set(canonical+".last_login",now);synchronized(state){state.count=0;state.lockedUntil=0;}return new Account(id,storedName,created,now);
        }catch(Exception e){return failed(canonical,state,now);}
    }
    private Account failed(String key,AttemptState state,long now){synchronized(state){state.count++;if(state.count>=5){state.count=0;state.lockedUntil=now+300;} }return null;}
    private static String key(String name){return "accounts."+name.toLowerCase(Locale.ROOT);}
    private static byte[] derive(char[] password,byte[] salt,int iterations)throws Exception{PBEKeySpec spec=new PBEKeySpec(password,salt,iterations,256);try{return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();}finally{spec.clearPassword();java.util.Arrays.fill(password,'\0');}}
    private static final class AttemptState{int count;long lockedUntil;}
    public record Account(UUID id,String name,long createdAt,long lastLogin){}
}
